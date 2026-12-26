package subscription

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/topology"
)

func readProtoVarint(b []byte, pos int) (uint64, int, bool) {
	var v uint64
	var shift uint
	for pos < len(b) && shift < 64 {
		c := b[pos]
		pos++
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, pos, true
		}
		shift += 7
	}
	return 0, pos, false
}

func skipProtoField(b []byte, pos int, wireType uint64) (int, bool) {
	switch wireType {
	case 0:
		_, next, ok := readProtoVarint(b, pos)
		return next, ok
	case 1:
		if pos+8 > len(b) {
			return 0, false
		}
		return pos + 8, true
	case 2:
		l, next, ok := readProtoVarint(b, pos)
		if !ok || l > uint64(len(b)-next) {
			return 0, false
		}
		return next + int(l), true
	case 5:
		if pos+4 > len(b) {
			return 0, false
		}
		return pos + 4, true
	default:
		return 0, false
	}
}

func parseMieruProtobuf(rawPayload string) (*ParsedProxy, bool) {
	fragName := ""
	if idx := strings.IndexByte(rawPayload, '#'); idx >= 0 {
		fragName = PercentDecode(rawPayload[idx+1:])
		rawPayload = rawPayload[:idx]
	}
	data, err := DecodeBase64Bytes(rawPayload)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	type pbBinding struct {
		port      int
		portRange string
		protocol  string
	}
	type pbServer struct {
		ip       string
		domain   string
		bindings []pbBinding
	}
	type pbDialer struct {
		set          bool
		protocol     string
		host         string
		port         int
		udpAssociate bool
		username     string
		password     string
	}
	type pbProfile struct {
		name           string
		user           string
		pass           string
		servers        []pbServer
		mtu            int
		multiplexing   string
		handshakeMode  string
		trafficPattern string
		dialer         pbDialer
	}

	parseDialer := func(b []byte) (pbDialer, bool) {
		res := pbDialer{set: true}
		var hasAuth bool
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return res, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return res, false
				}
				if v != 1 { // Only SOCKS5_PROXY_PROTOCOL (1) is defined/supported by Mieru.
					return res, false
				}
				res.protocol = "socks5"
				pos = n2
			case fn == 2 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return res, false
				}
				res.host = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 3 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok || v < 1 || v > 65535 {
					return res, false
				}
				res.port = int(v)
				pos = n2
			case fn == 4 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok || (v != 0 && v != 1) {
					return res, false
				}
				res.udpAssociate = v == 1
				pos = n2
			case fn == 5 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return res, false
				}
				hasAuth = true
				ab := b[n2 : n2+int(l)]
				ap := 0
				for ap < len(ab) {
					ak, an, ok := readProtoVarint(ab, ap)
					if !ok {
						return res, false
					}
					ap = an
					afn, awt := ak>>3, ak&0x07
					if (afn == 1 || afn == 2) && awt == 2 {
						al, an2, ok := readProtoVarint(ab, ap)
						if !ok || al > uint64(len(ab)-an2) {
							return res, false
						}
						sv := string(ab[an2 : an2+int(al)])
						if afn == 1 {
							res.username = sv
						} else {
							res.password = sv
						}
						ap = an2 + int(al)
					} else {
						return res, false
					}
				}
				pos = n2 + int(l)
			default:
				// Fail closed on unknown ClientDialer fields so routing/auth constraints are never silently ignored.
				return res, false
			}
		}
		if res.protocol != "socks5" || res.host == "" || res.port < 1 || res.port > 65535 {
			return res, false
		}
		if hasAuth && (res.username == "" || res.password == "") {
			return res, false
		}
		return res, true
	}

	parseBinding := func(b []byte) (pbBinding, bool) {
		var res pbBinding
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return res, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return res, false
				}
				res.port = int(v)
				pos = n2
			case fn == 2 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return res, false
				}
				switch v {
				case 1:
					res.protocol = "UDP"
				case 2:
					res.protocol = "TCP"
				}
				pos = n2
			case fn == 3 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return res, false
				}
				res.portRange = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			default:
				n2, ok := skipProtoField(b, pos, wt)
				if !ok {
					return res, false
				}
				pos = n2
			}
		}
		return res, true
	}

	parseServer := func(b []byte) (pbServer, bool) {
		var srv pbServer
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return srv, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return srv, false
				}
				srv.ip = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 2 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return srv, false
				}
				srv.domain = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 3 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return srv, false
				}
				binding, ok := parseBinding(b[n2 : n2+int(l)])
				if !ok {
					return srv, false
				}
				srv.bindings = append(srv.bindings, binding)
				pos = n2 + int(l)
			default:
				n2, ok := skipProtoField(b, pos, wt)
				if !ok {
					return srv, false
				}
				pos = n2
			}
		}
		return srv, true
	}

	parseProfile := func(b []byte) (pbProfile, bool) {
		var p pbProfile
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return p, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				p.name = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 2 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				ub := b[n2 : n2+int(l)]
				up := 0
				for up < len(ub) {
					uk, un, ok := readProtoVarint(ub, up)
					if !ok {
						return p, false
					}
					up = un
					ufn, uwt := uk>>3, uk&0x07
					if (ufn == 1 || ufn == 2) && uwt == 2 {
						ul, un2, ok := readProtoVarint(ub, up)
						if !ok || ul > uint64(len(ub)-un2) {
							return p, false
						}
						sv := string(ub[un2 : un2+int(ul)])
						if ufn == 1 {
							p.user = sv
						} else {
							p.pass = sv
						}
						up = un2 + int(ul)
					} else {
						un2, ok := skipProtoField(ub, up, uwt)
						if !ok {
							return p, false
						}
						up = un2
					}
				}
				pos = n2 + int(l)
			case fn == 3 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				srv, ok := parseServer(b[n2 : n2+int(l)])
				if !ok {
					return p, false
				}
				p.servers = append(p.servers, srv)
				pos = n2 + int(l)
			case fn == 4 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return p, false
				}
				p.mtu = int(v)
				pos = n2
			case fn == 5 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				mb := b[n2 : n2+int(l)]
				mp := 0
				for mp < len(mb) {
					mk, mn, ok := readProtoVarint(mb, mp)
					if !ok {
						return p, false
					}
					mp = mn
					mfn, mwt := mk>>3, mk&0x07
					if mfn == 1 && mwt == 0 {
						mv, mn2, ok := readProtoVarint(mb, mp)
						if !ok {
							return p, false
						}
						switch mv {
						case 1:
							p.multiplexing = "MULTIPLEXING_OFF"
						case 2:
							p.multiplexing = "MULTIPLEXING_LOW"
						case 3:
							p.multiplexing = "MULTIPLEXING_MIDDLE"
						case 4:
							p.multiplexing = "MULTIPLEXING_HIGH"
						}
						mp = mn2
					} else {
						mn2, ok := skipProtoField(mb, mp, mwt)
						if !ok {
							return p, false
						}
						mp = mn2
					}
				}
				pos = n2 + int(l)
			case fn == 6 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return p, false
				}
				switch v {
				case 1:
					p.handshakeMode = "HANDSHAKE_STANDARD"
				case 2:
					p.handshakeMode = "HANDSHAKE_NO_WAIT"
				}
				pos = n2
			case fn == 7 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				if l > 0 {
					p.trafficPattern = base64.StdEncoding.EncodeToString(b[n2 : n2+int(l)])
				}
				pos = n2 + int(l)
			case fn == 8 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				d, ok := parseDialer(b[n2 : n2+int(l)])
				if !ok {
					return p, false
				}
				p.dialer = d
				pos = n2 + int(l)
			case fn == 8:
				return p, false
			default:
				n2, ok := skipProtoField(b, pos, wt)
				if !ok {
					return p, false
				}
				pos = n2
			}
		}
		return p, true
	}

	var profiles []pbProfile
	activeName := ""
	pos := 0
	for pos < len(data) {
		key, next, ok := readProtoVarint(data, pos)
		if !ok {
			return nil, false
		}
		pos = next
		fn, wt := key>>3, key&0x07
		switch {
		case fn == 1 && wt == 2:
			l, n2, ok := readProtoVarint(data, pos)
			if !ok || l > uint64(len(data)-n2) {
				return nil, false
			}
			p, ok := parseProfile(data[n2 : n2+int(l)])
			if !ok {
				return nil, false
			}
			profiles = append(profiles, p)
			pos = n2 + int(l)
		case fn == 2 && wt == 2:
			l, n2, ok := readProtoVarint(data, pos)
			if !ok || l > uint64(len(data)-n2) {
				return nil, false
			}
			activeName = strings.TrimSpace(string(data[n2 : n2+int(l)]))
			pos = n2 + int(l)
		default:
			n2, ok := skipProtoField(data, pos, wt)
			if !ok {
				return nil, false
			}
			pos = n2
		}
	}
	if len(profiles) == 0 {
		return nil, false
	}
	chosen := profiles[0]
	if activeName != "" {
		foundActive := false
		for _, p := range profiles {
			if p.name == activeName {
				chosen = p
				foundActive = true
				break
			}
		}
		if !foundActive {
			return nil, false
		}
	}
	if chosen.user == "" || chosen.pass == "" || len(chosen.servers) == 0 {
		return nil, false
	}
	srv := chosen.servers[0]
	host := firstNonEmpty(srv.domain, srv.ip)
	if host == "" || len(srv.bindings) == 0 {
		return nil, false
	}
	binding := srv.bindings[0]
	if binding.protocol != "TCP" && binding.protocol != "UDP" {
		return nil, false
	}
	portRange := binding.portRange
	port := binding.port
	if portRange != "" {
		port = FirstPort(portRange)
	}
	if port < 1 || port > 65535 {
		return nil, false
	}
	transport := binding.protocol
	name := firstNonEmpty(fragName, chosen.name, fmt.Sprintf("Mieru %s:%d", host, port))
	cfg := topology.NodeDefaults()
	cfg.Protocol = "MIERU"
	cfg.Server = host
	cfg.ServerPort = port
	cfg.MieruPortRange = portRange
	cfg.MieruTransport = transport
	cfg.Username = chosen.user
	cfg.Password = chosen.pass
	cfg.MieruMultiplexing = chosen.multiplexing
	cfg.MieruHandshakeMode = chosen.handshakeMode
	cfg.MieruTrafficPattern = chosen.trafficPattern
	if chosen.mtu >= 576 {
		cfg.MieruMtu = chosen.mtu
	}
	if chosen.dialer.set {
		cfg.MieruDialerProtocol = chosen.dialer.protocol
		cfg.MieruDialerHost = chosen.dialer.host
		cfg.MieruDialerPort = chosen.dialer.port
		cfg.MieruDialerUdpAssociate = chosen.dialer.udpAssociate
		cfg.MieruDialerUsername = chosen.dialer.username
		cfg.MieruDialerPassword = chosen.dialer.password
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseMieru(line string) (*ParsedProxy, bool) {
	if strings.HasPrefix(strings.ToLower(line), "mieru://") && !strings.Contains(line, "@") {
		if parsed, ok := parseMieruProtobuf(line[len("mieru://"):]); ok {
			return parsed, true
		}
	}
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	if user == "" || pass == "" {
		return nil, false
	}
	q := u.Query()
	ports := q["port"]
	protos := q["protocol"]
	if len(ports) > 0 && len(protos) > 0 && len(ports) != len(protos) && (len(ports) > 1 || len(protos) > 1) {
		return nil, false
	}
	firstPort := u.Port()
	if len(ports) > 0 && strings.TrimSpace(ports[0]) != "" {
		firstPort = strings.TrimSpace(ports[0])
	}
	port := 0
	portRange := firstNonEmpty(q.Get("port-range"), q.Get("port_range"))
	if portRange == "" && strings.Contains(firstPort, "-") {
		portRange = strings.TrimSpace(firstPort)
	}
	if portRange != "" {
		port = FirstPort(portRange)
	} else {
		port = PortOrDefault(firstPort, 0)
	}
	if port < 1 || port > 65535 {
		return nil, false
	}
	firstProto := ""
	if len(protos) > 0 {
		firstProto = strings.TrimSpace(protos[0])
	}
	rawTransport := firstNonEmpty(firstProto, strings.TrimSpace(q.Get("transport")))
	transport := "TCP"
	if rawTransport != "" {
		upperTr := strings.ToUpper(rawTransport)
		if upperTr != "TCP" && upperTr != "UDP" {
			return nil, false
		}
		transport = upperTr
	}
	name := firstNonEmpty(ShareName(u), q.Get("profile"), fmt.Sprintf("Mieru %s:%d", u.Hostname(), port))
	cfg := topology.NodeDefaults()
	cfg.Protocol = "MIERU"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.MieruPortRange = portRange
	cfg.MieruTransport = transport
	cfg.Username = user
	cfg.Password = pass
	cfg.MieruMultiplexing = firstNonEmpty(q.Get("multiplexing"), q.Get("mux"))
	cfg.MieruHandshakeMode = firstNonEmpty(q.Get("handshake-mode"), q.Get("handshake_mode"))
	cfg.MieruTrafficPattern = firstNonEmpty(q.Get("traffic-pattern"), q.Get("traffic_pattern"))
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu >= 576 {
		cfg.MieruMtu = mtu
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}
