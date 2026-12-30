package subscription

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Keep the legacy subscription format negotiation used by saved groups.
	DefaultUserAgent      = "HacBox/0.2.5 (Prefer ClashMeta Format; clash-verge; mihomo)"
	providerBatch         = 4
	maxProviderBodyBytes  = 8 << 20
	maxProviderTotalBytes = 32 << 20
	maxProviderCount      = 64
	maxProviderNodes      = 20000
)

type providerResult struct {
	body  []byte
	issue string
}

// Charge decompressed response bytes as they are read, including partial
// downloads. A failed request cannot return its spent bytes to the batch.
type providerBody struct {
	io.Reader
	left *atomic.Int64
}

func (b providerBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p[:min(len(p), int(max(0, b.left.Load()))+1)])
	if b.left.Add(-int64(n)) < 0 {
		return 0, fmt.Errorf("provider body budget exceeded")
	}
	return n, err
}

// Keep provider URLs, headers and server errors out of diagnostics.
func fetchProvider(ctx context.Context, spec ProxyProviderSpec, client *http.Client, policy providerPolicy, ua string, left *atomic.Int64) providerResult {
	if !strings.EqualFold(spec.Type, "http") {
		return providerResult{issue: "不支持此提供方类型"}
	}
	u, err := url.ParseRequestURI(spec.URL)
	if err != nil || !policy.allows(u) {
		return providerResult{issue: "提供方地址不符合订阅来源限制"}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return providerResult{issue: "地址无效，无法加载节点"}
	}
	req.Header.Set("User-Agent", ua)
	for k, v := range spec.Headers {
		switch http.CanonicalHeaderKey(k) {
		case "Accept", "Accept-Language", "User-Agent":
		case "Authorization":
			if !policy.sameHost(u) || u.Scheme != "https" || !strings.EqualFold(u.Host, policy.source.Host) {
				return providerResult{issue: "无法向其他来源传递认证信息"}
			}
		default:
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return providerResult{issue: "下载失败，无法加载节点"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return providerResult{issue: "服务器响应异常，无法加载节点"}
	}
	if resp.ContentLength > maxProviderBodyBytes {
		return providerResult{issue: "提供方内容超过大小限制"}
	}
	body, err := io.ReadAll(io.LimitReader(providerBody{resp.Body, left}, maxProviderBodyBytes+1))
	if err != nil {
		return providerResult{issue: "读取失败，无法加载节点"}
	}
	if len(body) > maxProviderBodyBytes {
		return providerResult{issue: "提供方内容超过大小限制"}
	}
	return providerResult{body: body}
}

// FetchAndMergeProxyProviders bounds the number and size of buffered bodies.
// Only network I/O runs concurrently. Merge in source order so duplicate
// labels, detours, policy members and warning positions stay deterministic.
func FetchAndMergeProxyProviders(ctx context.Context, bundle *ParsedBundle, proxyPort int, userAgent, subscriptionURL string) {
	Route{ProxyPort: proxyPort}.FetchProviders(ctx, bundle, userAgent, subscriptionURL)
}

func (route Route) FetchProviders(ctx context.Context, bundle *ParsedBundle, userAgent, subscriptionURL string) {
	if bundle == nil || len(bundle.ProxyProviders) == 0 {
		return
	}
	failed := func(pos int) {
		bundle.warn("proxy-providers", pos+1, "提供方数量或累计数据超过限制", true)
		bundle.ProviderFetchFailures = append(bundle.ProviderFetchFailures, bundle.ProxyProviders[pos].Name)
	}
	if len(bundle.ProxyProviders) > maxProviderCount {
		failed(maxProviderCount)
		return
	}
	parent, _ := url.Parse(subscriptionURL)
	policy := providerPolicy{parent}
	client := policy.client(route)
	defer client.CloseIdleConnections()
	ctx, stop := context.WithTimeout(ctx, 45*time.Second)
	defer stop()
	var remainingBytes atomic.Int64
	remainingBytes.Store(maxProviderTotalBytes)
	if strings.TrimSpace(userAgent) == "" {
		userAgent = DefaultUserAgent
	}

	for start := 0; start < len(bundle.ProxyProviders); start += providerBatch {
		if ctx.Err() != nil {
			bundle.warn("proxy-providers", start+1, "提供方加载超时或已取消", true)
			bundle.ProviderFetchFailures = append(bundle.ProviderFetchFailures, bundle.ProxyProviders[start].Name)
			return
		}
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
			wg.Go(func() { results[i] = fetchProvider(batchCtx, spec, client, policy, userAgent, &remainingBytes) })
		}
		wg.Wait()
		cancel()
		if remainingBytes.Load() < 0 {
			failed(start)
			return
		}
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
