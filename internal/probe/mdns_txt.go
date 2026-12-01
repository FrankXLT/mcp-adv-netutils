package probe

import (
	"strconv"
	"strings"
)

func unescapeDNSSD(raw string) string {
	return unescapeDNSSDRaw(trimTrailingUnescapedDot(raw))
}

func trimTrailingUnescapedDot(s string) string {
	if !strings.HasSuffix(s, ".") {
		return s
	}
	bs := 0
	for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
		bs++
	}
	if bs%2 == 0 {
		return s[:len(s)-1]
	}
	return s
}

func unescapeDNSSDRaw(raw string) string {
	if raw == "" || !strings.ContainsRune(raw, '\\') {
		return raw
	}
	buf := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			buf = append(buf, raw[i])
			continue
		}
		if val, is3Digits := parseDecimalEscape(raw[i+1:]); is3Digits {
			if val <= 255 {
				buf = append(buf, byte(val))
				i += 3
				continue
			}
			buf = append(buf, '\\')
			continue
		}
		if i+1 < len(raw) {
			buf = append(buf, raw[i+1])
			i++
			continue
		}
		buf = append(buf, '\\')
	}
	return string(buf)
}

func parseDecimalEscape(s string) (int, bool) {
	if len(s) < 3 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' || s[2] < '0' || s[2] > '9' {
		return 0, false
	}
	return int(s[0]-'0')*100 + int(s[1]-'0')*10 + int(s[2]-'0'), true
}

func parseMDNSTXTFields(infoFields []string, rawInfo string) map[string]string {
	fields := infoFields
	if len(fields) == 0 && rawInfo != "" {
		fields = strings.Split(rawInfo, "|")
	}
	out := make(map[string]string, len(fields))
	for _, field := range fields {
		if k, v, ok := strings.Cut(field, "="); ok {
			if key := strings.ToLower(strings.TrimSpace(k)); key != "" {
				if existing, exists := out[key]; !exists || existing == "" {
					out[key] = unescapeDNSSDRaw(v)
				}
			}
		}
	}
	return out
}

func extractFriendlyServiceMetadata(txt map[string]string) (string, string, string) {
	return pickHumanFriendlyName(txt, []string{"fn", "dn", "ty", "md", "model"}),
		firstTXTValue(txt, []string{"md", "model"}),
		firstTXTValue(txt, []string{"mf", "manufacturer", "mn"})
}

func pickHumanFriendlyName(txt map[string]string, keys []string) string {
	fallback := ""
	for _, k := range keys {
		val := strings.TrimSpace(txt[k])
		if val == "" {
			continue
		}
		if !isUUIDPlaceholder(val) {
			return val
		}
		if fallback == "" {
			fallback = val
		}
	}
	return fallback
}

func firstTXTValue(txt map[string]string, keys []string) string {
	for _, k := range keys {
		if val := strings.TrimSpace(txt[k]); val != "" {
			return val
		}
	}
	return ""
}

func isUUIDPlaceholder(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) >= 5 && strings.EqualFold(s[:5], "uuid:") {
		s = strings.TrimSpace(s[5:])
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
	if len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		return isHexString(s[:8]) && isHexString(s[9:13]) && isHexString(s[14:18]) && isHexString(s[19:23]) && isHexString(s[24:])
	}
	return len(s) == 32 && isHexString(s)
}

func isHexString(s string) bool {
	return s != "" && strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

func buildServiceDedupeKey(svc DiscoveredService) string {
	name := firstNonEmpty(svc.Name, firstNonEmpty(svc.FriendlyName, svc.Host))
	return strings.ToLower(strings.TrimSpace(svc.Protocol)) + "|" +
		normalizeDedupePart(svc.ServiceType) + "|" + normalizeDedupePart(name) + "|" +
		strings.ToLower(strings.TrimSpace(svc.IP)) + "|" + strconv.Itoa(svc.Port)
}

func normalizeDedupePart(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(unescapeDNSSD(s)), " "))
}

func mergeDiscoveredService(dst *DiscoveredService, src DiscoveredService) {
	if dst.FriendlyName == "" || (isUUIDPlaceholder(dst.FriendlyName) && src.FriendlyName != "" && !isUUIDPlaceholder(src.FriendlyName)) {
		dst.FriendlyName = src.FriendlyName
	}
	dst.ModelName = firstNonEmpty(dst.ModelName, src.ModelName)
	dst.Manufacturer = firstNonEmpty(dst.Manufacturer, src.Manufacturer)
	dst.Host = firstNonEmpty(dst.Host, src.Host)
	dst.Location = firstNonEmpty(dst.Location, src.Location)
	dst.PresentationURL = firstNonEmpty(dst.PresentationURL, src.PresentationURL)
	dst.Info = firstNonEmpty(dst.Info, src.Info)
	dst.Server = firstNonEmpty(dst.Server, src.Server)
}
