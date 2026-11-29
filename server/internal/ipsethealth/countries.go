package ipsethealth

import (
	"sort"
	"strings"

	"github.com/zinin/vpn-director/server/internal/vpnconfig"
)

// countryCodes is the exact 249-entry ISO-3166-1 alpha-2 set defined by
// ALL_COUNTRY_CODES in router/opt/vpn-director/lib/ipset.sh. Parity is pinned
// by TestValidCountryCode_MatchesShellList.
var countryCodes = map[string]struct{}{
	"ad": {}, "ae": {}, "af": {}, "ag": {}, "ai": {}, "al": {}, "am": {}, "ao": {},
	"aq": {}, "ar": {}, "as": {}, "at": {}, "au": {}, "aw": {}, "ax": {}, "az": {},
	"ba": {}, "bb": {}, "bd": {}, "be": {}, "bf": {}, "bg": {}, "bh": {}, "bi": {},
	"bj": {}, "bl": {}, "bm": {}, "bn": {}, "bo": {}, "bq": {}, "br": {}, "bs": {},
	"bt": {}, "bv": {}, "bw": {}, "by": {}, "bz": {}, "ca": {}, "cc": {}, "cd": {},
	"cf": {}, "cg": {}, "ch": {}, "ci": {}, "ck": {}, "cl": {}, "cm": {}, "cn": {},
	"co": {}, "cr": {}, "cu": {}, "cv": {}, "cw": {}, "cx": {}, "cy": {}, "cz": {},
	"de": {}, "dj": {}, "dk": {}, "dm": {}, "do": {}, "dz": {}, "ec": {}, "ee": {},
	"eg": {}, "eh": {}, "er": {}, "es": {}, "et": {}, "fi": {}, "fj": {}, "fk": {},
	"fm": {}, "fo": {}, "fr": {}, "ga": {}, "gb": {}, "gd": {}, "ge": {}, "gf": {},
	"gg": {}, "gh": {}, "gi": {}, "gl": {}, "gm": {}, "gn": {}, "gp": {}, "gq": {},
	"gr": {}, "gs": {}, "gt": {}, "gu": {}, "gw": {}, "gy": {}, "hk": {}, "hm": {},
	"hn": {}, "hr": {}, "ht": {}, "hu": {}, "id": {}, "ie": {}, "il": {}, "im": {},
	"in": {}, "io": {}, "iq": {}, "ir": {}, "is": {}, "it": {}, "je": {}, "jm": {},
	"jo": {}, "jp": {}, "ke": {}, "kg": {}, "kh": {}, "ki": {}, "km": {}, "kn": {},
	"kp": {}, "kr": {}, "kw": {}, "ky": {}, "kz": {}, "la": {}, "lb": {}, "lc": {},
	"li": {}, "lk": {}, "lr": {}, "ls": {}, "lt": {}, "lu": {}, "lv": {}, "ly": {},
	"ma": {}, "mc": {}, "md": {}, "me": {}, "mf": {}, "mg": {}, "mh": {}, "mk": {},
	"ml": {}, "mm": {}, "mn": {}, "mo": {}, "mp": {}, "mq": {}, "mr": {}, "ms": {},
	"mt": {}, "mu": {}, "mv": {}, "mw": {}, "mx": {}, "my": {}, "mz": {}, "na": {},
	"nc": {}, "ne": {}, "nf": {}, "ng": {}, "ni": {}, "nl": {}, "no": {}, "np": {},
	"nr": {}, "nu": {}, "nz": {}, "om": {}, "pa": {}, "pe": {}, "pf": {}, "pg": {},
	"ph": {}, "pk": {}, "pl": {}, "pm": {}, "pn": {}, "pr": {}, "ps": {}, "pt": {},
	"pw": {}, "py": {}, "qa": {}, "re": {}, "ro": {}, "rs": {}, "ru": {}, "rw": {},
	"sa": {}, "sb": {}, "sc": {}, "sd": {}, "se": {}, "sg": {}, "sh": {}, "si": {},
	"sj": {}, "sk": {}, "sl": {}, "sm": {}, "sn": {}, "so": {}, "sr": {}, "ss": {},
	"st": {}, "sv": {}, "sx": {}, "sy": {}, "sz": {}, "tc": {}, "td": {}, "tf": {},
	"tg": {}, "th": {}, "tj": {}, "tk": {}, "tl": {}, "tm": {}, "tn": {}, "to": {},
	"tr": {}, "tt": {}, "tv": {}, "tw": {}, "tz": {}, "ua": {}, "ug": {}, "um": {},
	"us": {}, "uy": {}, "uz": {}, "va": {}, "vc": {}, "ve": {}, "vg": {}, "vi": {},
	"vn": {}, "vu": {}, "wf": {}, "ws": {}, "ye": {}, "yt": {}, "za": {}, "zm": {},
	"zw": {},
}

// ValidCountryCode reports whether code is a lowercase 2-letter ISO country code
// accepted by lib/ipset.sh.
func ValidCountryCode(code string) bool {
	if len(code) != 2 {
		return false
	}
	_, ok := countryCodes[code]
	return ok
}

// ConfiguredCountries extracts the sorted unique valid country codes from both
// Tunnel Director tunnel exclusions and Xray exclude_sets, matching shell
// _ipset_configured_countries.
func ConfiguredCountries(cfg *vpnconfig.VPNDirectorConfig) []string {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(raw string) {
		c := strings.ToLower(strings.TrimSpace(raw))
		if ValidCountryCode(c) {
			seen[c] = struct{}{}
		}
	}
	for _, tun := range cfg.TunnelDirector.Tunnels {
		for _, item := range tun.Exclude {
			add(item)
		}
	}
	for _, item := range cfg.Xray.ExcludeSets {
		add(item)
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
