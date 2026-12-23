package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
)

func (e *Engine) SetTailscaleStatusListener(fn func(model.TailscaleStatusSnapshot)) {
	e.mu.Lock()
	e.tsListener = fn
	e.mu.Unlock()
}

func (e *Engine) TailscaleStatus() model.TailscaleStatusSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tailscaleStatusLocked()
}

func (e *Engine) tailscaleStatusLocked() model.TailscaleStatusSnapshot {
	if e.box == nil {
		return model.TailscaleStatusSnapshot{
			Running:        false,
			EndpointActive: false,
			Peers:          []model.TailscalePeerStatus{},
		}
	}
	if !e.tsActive {
		return model.TailscaleStatusSnapshot{
			Running:        true,
			EndpointActive: false,
			Peers:          []model.TailscalePeerStatus{},
		}
	}
	if e.tsStatus != nil {
		return cloneTailscaleSnapshot(*e.tsStatus)
	}
	return model.TailscaleStatusSnapshot{
		Running:        true,
		EndpointActive: true,
		BackendState:   "Starting",
		Peers:          []model.TailscalePeerStatus{},
	}
}

func findTailscaleEndpoint(b *box.Box) (adapter.TailscaleEndpoint, bool) {
	if b == nil || b.Endpoint() == nil {
		return nil, false
	}
	if ep, ok := b.Endpoint().Get(config.TailscaleEndpointTag); ok {
		if tsEp, ok := ep.(adapter.TailscaleEndpoint); ok {
			return tsEp, true
		}
	}
	for _, ep := range b.Endpoint().Endpoints() {
		if tsEp, ok := ep.(adapter.TailscaleEndpoint); ok {
			return tsEp, true
		}
	}
	return nil, false
}

func (e *Engine) startTailscaleWatcherLocked(ctx context.Context) {
	e.tsGen++
	gen := e.tsGen
	e.tsActive = false
	e.tsStatus = nil

	tsEp, ok := findTailscaleEndpoint(e.box)
	if !ok {
		return
	}
	e.tsActive = true
	initial := model.TailscaleStatusSnapshot{
		Running:        true,
		EndpointActive: true,
		BackendState:   "Starting",
		Peers:          []model.TailscalePeerStatus{},
	}
	e.tsStatus = &initial
	listener := e.tsListener
	if listener != nil {
		snapCopy := cloneTailscaleSnapshot(initial)
		go listener(snapCopy)
	}

	go func() {
		err := tsEp.SubscribeTailscaleStatus(ctx, func(st *adapter.TailscaleEndpointStatus) {
			snap := convertTailscaleEndpointStatus(st)
			e.mu.Lock()
			if e.tsGen != gen {
				e.mu.Unlock()
				return
			}
			snapCopy := cloneTailscaleSnapshot(snap)
			e.tsStatus = &snapCopy
			cb := e.tsListener
			e.mu.Unlock()
			if cb != nil {
				cb(cloneTailscaleSnapshot(snap))
			}
		})
		if err != nil && ctx.Err() == nil {
			e.mu.Lock()
			if e.tsGen != gen {
				e.mu.Unlock()
				return
			}
			cur := e.tailscaleStatusLocked()
			cur.Error = err.Error()
			snapCopy := cloneTailscaleSnapshot(cur)
			e.tsStatus = &snapCopy
			cb := e.tsListener
			e.mu.Unlock()
			if cb != nil {
				cb(cloneTailscaleSnapshot(cur))
			}
		}
	}()
}

func (e *Engine) activeTailscaleEndpoint() (adapter.TailscaleEndpoint, error) {
	e.mu.Lock()
	b := e.box
	e.mu.Unlock()
	if b == nil {
		return nil, fmt.Errorf("core is not running")
	}
	tsEp, ok := findTailscaleEndpoint(b)
	if !ok {
		return nil, fmt.Errorf("Tailscale endpoint is not enabled")
	}
	return tsEp, nil
}

func (e *Engine) SetTailscaleExitNode(ctx context.Context, stableID string) error {
	tsEp, err := e.activeTailscaleEndpoint()
	if err != nil {
		return err
	}
	return tsEp.SetTailscaleExitNode(ctx, strings.TrimSpace(stableID))
}

func (e *Engine) LogoutTailscale(ctx context.Context) error {
	tsEp, err := e.activeTailscaleEndpoint()
	if err != nil {
		return err
	}
	return tsEp.Logout(ctx)
}

func (e *Engine) PingTailscalePeer(ctx context.Context, peerIP string, timeout time.Duration) (model.TailscalePingResult, error) {
	tsEp, err := e.activeTailscaleEndpoint()
	if err != nil {
		return model.TailscalePingResult{}, err
	}
	peerIP = strings.TrimSpace(peerIP)
	if peerIP == "" {
		return model.TailscalePingResult{}, fmt.Errorf("peer IP is empty")
	}
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 8 * time.Second
	}
	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resultCh := make(chan model.TailscalePingResult, 1)
	errCh := make(chan error, 1)
	go func() {
		pingErr := tsEp.StartTailscalePing(pingCtx, peerIP, func(r *adapter.TailscalePingResult) {
			if r == nil {
				return
			}
			select {
			case resultCh <- model.TailscalePingResult{
				LatencyMs:      r.LatencyMs,
				IsDirect:       r.IsDirect,
				Endpoint:       r.Endpoint,
				PeerRelay:      r.PeerRelay,
				DERPRegionID:   r.DERPRegionID,
				DERPRegionCode: r.DERPRegionCode,
				Error:          r.Error,
			}:
				cancel()
			default:
			}
		})
		errCh <- pingErr
	}()

	select {
	case res := <-resultCh:
		<-errCh
		return res, nil
	case pingErr := <-errCh:
		select {
		case res := <-resultCh:
			return res, nil
		default:
		}
		if pingErr != nil {
			return model.TailscalePingResult{}, pingErr
		}
		return model.TailscalePingResult{}, fmt.Errorf("ping ended without result")
	case <-pingCtx.Done():
		<-errCh
		select {
		case res := <-resultCh:
			return res, nil
		default:
		}
		return model.TailscalePingResult{}, fmt.Errorf("ping timed out")
	}
}

func convertTailscaleEndpointStatus(st *adapter.TailscaleEndpointStatus) model.TailscaleStatusSnapshot {
	if st == nil {
		return model.TailscaleStatusSnapshot{
			Running:        true,
			EndpointActive: true,
			Peers:          []model.TailscalePeerStatus{},
		}
	}
	out := model.TailscaleStatusSnapshot{
		Running:        true,
		EndpointActive: true,
		BackendState:   st.BackendState,
		AuthURL:        st.AuthURL,
		NetworkName:    st.NetworkName,
		MagicDNSSuffix: st.MagicDNSSuffix,
		KeyAuth:        st.KeyAuth,
		Peers:          []model.TailscalePeerStatus{},
	}
	if st.Self != nil {
		self := convertTailscalePeer(st.Self)
		out.Self = &self
	}
	if st.ExitNode != nil {
		exit := convertTailscalePeer(st.ExitNode)
		out.ExitNode = &exit
	}
	for _, grp := range st.UserGroups {
		if grp == nil {
			continue
		}
		for _, peer := range grp.Peers {
			if peer == nil {
				continue
			}
			out.Peers = append(out.Peers, convertTailscalePeer(peer))
		}
	}
	sort.SliceStable(out.Peers, func(i, j int) bool {
		if out.Peers[i].Online != out.Peers[j].Online {
			return out.Peers[i].Online
		}
		ni := strings.ToLower(peerSortName(out.Peers[i]))
		nj := strings.ToLower(peerSortName(out.Peers[j]))
		if ni != nj {
			return ni < nj
		}
		return out.Peers[i].StableID < out.Peers[j].StableID
	})
	return out
}

func peerSortName(p model.TailscalePeerStatus) string {
	if s := strings.TrimSpace(p.HostName); s != "" {
		return s
	}
	return strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
}

func convertTailscalePeer(p *adapter.TailscalePeer) model.TailscalePeerStatus {
	ips := make([]string, len(p.TailscaleIPs))
	copy(ips, p.TailscaleIPs)
	return model.TailscalePeerStatus{
		StableID:       p.StableID,
		HostName:       p.HostName,
		DNSName:        strings.TrimSuffix(p.DNSName, "."),
		OS:             p.OS,
		TailscaleIPs:   ips,
		Online:         p.Online,
		ExitNode:       p.ExitNode,
		ExitNodeOption: p.ExitNodeOption,
		Expired:        p.Expired,
		Active:         p.Active,
		RxBytes:        p.RxBytes,
		TxBytes:        p.TxBytes,
		LastSeen:       p.LastSeen,
		KeyExpiry:      p.KeyExpiry,
	}
}

func cloneTailscaleSnapshot(s model.TailscaleStatusSnapshot) model.TailscaleStatusSnapshot {
	out := s
	if s.Self != nil {
		cp := *s.Self
		cp.TailscaleIPs = append([]string(nil), s.Self.TailscaleIPs...)
		out.Self = &cp
	}
	if s.ExitNode != nil {
		cp := *s.ExitNode
		cp.TailscaleIPs = append([]string(nil), s.ExitNode.TailscaleIPs...)
		out.ExitNode = &cp
	}
	out.Peers = make([]model.TailscalePeerStatus, len(s.Peers))
	for i, p := range s.Peers {
		cp := p
		cp.TailscaleIPs = append([]string(nil), p.TailscaleIPs...)
		out.Peers[i] = cp
	}
	return out
}
