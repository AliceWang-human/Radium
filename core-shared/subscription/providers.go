package subscription

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// Keep the legacy subscription format negotiation used by saved groups.
	DefaultUserAgent     = "HacBox/0.2.5 (Prefer ClashMeta Format; clash-verge; mihomo)"
	providerBatch        = 4
	maxProviderBodyBytes = 8 << 20
)

type providerResult struct {
	body  []byte
	issue string
}

// A single deadline covers dialing and reading the complete body. Only
// transport failures can trigger a direct retry. Never log provider URLs.
func fetchProvider(ctx context.Context, spec ProxyProviderSpec, clients []*http.Client, userAgent string) providerResult {
	if !strings.EqualFold(spec.Type, "http") {
		return providerResult{issue: "不支持此提供方类型"}
	}
	u, err := url.ParseRequestURI(spec.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return providerResult{issue: "地址无效，无法加载节点"}
	}
	for i, client := range clients {
		if ctx.Err() != nil {
			break
		}
		budget := 10 * time.Second
		if end, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(end)/time.Duration(len(clients)-i))
		}
		requestCtx, cancel := context.WithTimeout(ctx, budget)
		result, retry := readProvider(requestCtx, client, spec, userAgent)
		cancel()
		if !retry || i == len(clients)-1 {
			return result
		}
	}
	return providerResult{issue: "下载已取消或超时"}
}

func readProvider(ctx context.Context, client *http.Client, spec ProxyProviderSpec, ua string) (providerResult, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return providerResult{issue: "地址无效，无法加载节点"}, false
	}
	req.Header.Set("User-Agent", ua)
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return providerResult{issue: "下载失败，无法加载节点"}, true
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return providerResult{issue: "服务器响应异常，无法加载节点"}, false
	}
	if resp.ContentLength > maxProviderBodyBytes {
		return providerResult{issue: "提供方内容超过大小限制"}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBodyBytes+1))
	if err != nil {
		return providerResult{issue: "读取失败，无法加载节点"}, true
	}
	if len(body) > maxProviderBodyBytes {
		return providerResult{issue: "提供方内容超过大小限制"}, false
	}
	return providerResult{body: body}, false
}

// FetchAndMergeProxyProviders bounds the number and size of buffered bodies.
// Only network I/O runs concurrently. Merge in source order so duplicate
// labels, detours, policy members and warning positions stay deterministic.
func FetchAndMergeProxyProviders(ctx context.Context, bundle *ParsedBundle, proxyPort int, userAgent string) {
	if bundle == nil || len(bundle.ProxyProviders) == 0 {
		return
	}
	direct := &http.Client{Transport: &http.Transport{}}
	defer direct.CloseIdleConnections()
	clients := []*http.Client{direct}
	if proxyPort > 0 {
		proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", proxyPort)}
		via := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
		defer via.CloseIdleConnections()
		clients = []*http.Client{via, direct}
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = DefaultUserAgent
	}

	for start := 0; start < len(bundle.ProxyProviders); start += providerBatch {
		rest := bundle.ProxyProviders[start:]
		batch := rest[:min(providerBatch, len(rest))]
		// Reserve time for later providers. Early completions return their
		// unused budget to the next batch.
		batchCtx := ctx
		cancel := func() {}
		if end, ok := ctx.Deadline(); ok {
			remaining := (len(rest) + providerBatch - 1) / providerBatch
			batchCtx, cancel = context.WithTimeout(ctx, time.Until(end)/time.Duration(remaining))
		}
		results := make([]providerResult, len(batch))
		var wg sync.WaitGroup
		for i, spec := range batch {
			wg.Go(func() { results[i] = fetchProvider(batchCtx, spec, clients, userAgent) })
		}
		wg.Wait()
		cancel()
		for i, spec := range batch {
			r := results[i]
			if r.issue == "" {
				added, valid, err := mergeProviderProxiesDetailed(bundle, spec, string(r.body))
				switch {
				case err != nil:
					r.issue = "解析失败，无法加载节点"
				case valid == 0:
					r.issue = "未返回可用节点"
				case added == 0:
					bundle.warn("proxy-providers", start+i+1, "没有符合筛选条件的节点", false)
				}
			}
			if r.issue != "" {
				bundle.warn("proxy-providers", start+i+1, r.issue, true)
				bundle.ProviderFetchFailures = append(bundle.ProviderFetchFailures, spec.Name)
			}
		}
	}
	ExpandProviderGroups(bundle)
}
