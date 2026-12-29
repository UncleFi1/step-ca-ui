package middleware

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ParseTrustedProxies разбирает список IP и подсетей через запятую или пробел.
// Некорректные записи пропускаются с предупреждением в логе.
func ParseTrustedProxies(list string) []netip.Prefix {
	var out []netip.Prefix
	for _, item := range strings.FieldsFunc(list, func(c rune) bool { return c == ',' || c == ' ' }) {
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		log.Printf("[!] TRUSTED_PROXIES: ignoring invalid entry %q", item)
	}
	return out
}

// ClientIP записывает в r.RemoteAddr адрес клиента без порта.
//
// Заголовкам X-Forwarded-For и X-Real-IP верим, только если запрос пришёл от
// доверенного прокси. Иначе любой клиент мог бы подставить чужой адрес и обойти
// ограничение попыток входа.
func ClientIP(trusted []netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = resolveClientIP(r, trusted)
			next.ServeHTTP(w, r)
		})
	}
}

func resolveClientIP(r *http.Request, trusted []netip.Prefix) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !isTrusted(peer, trusted) {
		return peer.String()
	}

	// Идём справа налево: правые адреса дописали наши прокси, а левые мог
	// прислать сам клиент. Первый недоверенный адрес и есть клиент.
	if chain := strings.Join(r.Header.Values("X-Forwarded-For"), ","); chain != "" {
		client := peer
		hops := strings.Split(chain, ",")
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			client = a.Unmap()
			if !isTrusted(client, trusted) {
				break
			}
		}
		return client.String()
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
		return a.Unmap().String()
	}
	return peer.String()
}

func isTrusted(ip netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
