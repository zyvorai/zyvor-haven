// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import "strings"

// spotCSS styles the scene illustrations of the hosted pages (spotScenes). Like
// the rest of the theme it is plain CSS: colours come from the theme variables
// (light and dark), nothing is loaded, nothing is animated except the success
// tick, which the reduced-motion rule of themeCSS switches off.
const spotCSS = `
.hero[data-spot]{width:132px;height:92px;margin-bottom:16px;filter:none}
.hero .sp-bl{fill:url(#hg);opacity:.16}
.hero .sp-sh{fill:var(--text);opacity:.07}
.hero .sp-c{fill:var(--card);stroke:var(--line);stroke-width:1.5}
.hero .sp-s{fill:var(--surface);stroke:none}
.hero .sp-m{fill:var(--line);stroke:none}
.hero .sp-l{fill:none;stroke:var(--muted);stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}
.hero .sp-d{fill:none;stroke:var(--muted);stroke-width:2.2;stroke-dasharray:4 6;stroke-linecap:round;stroke-linejoin:round;opacity:.7}
.hero .sp-a{fill:none;stroke:var(--accent);stroke-width:2.8;stroke-linecap:round;stroke-linejoin:round}
.hero .sp-g{fill:url(#hg)}
.hero .sp-gs{fill:url(#hg);stroke:var(--card);stroke-width:3;stroke-linejoin:round}
.hero .sp-w{fill:#fff}
.hero .sp-wl{fill:none;stroke:#fff;stroke-width:3.2;stroke-linecap:round;stroke-linejoin:round}
.hero .sp-ok{fill:var(--ok)}.hero .sp-er{fill:var(--err)}.hero .sp-wn{fill:var(--warn)}
.hero .sp-wnj{stroke:var(--warn);stroke-width:7;stroke-linejoin:round}
.hero .sp-ring{fill:none;stroke:var(--line);stroke-width:7}
.hero .sp-okr,.hero .sp-wnr{fill:none;stroke-width:7;stroke-linecap:round}
.hero .sp-okr{stroke:var(--ok)}.hero .sp-wnr{stroke:var(--warn)}
.hero .sp-okl,.hero .sp-wnl{fill:none;stroke-width:3.4;stroke-linecap:round;stroke-linejoin:round}
.hero .sp-okl{stroke:var(--ok)}.hero .sp-wnl{stroke:var(--warn)}
.hero .sw15{stroke-width:1.5}.hero .sw24{stroke-width:2.4}.hero .sw26{stroke-width:2.6}.hero .sw3{stroke-width:3}.hero .sw34{stroke-width:3.4}.hero .sw35{stroke-width:3.5}.hero .sw36{stroke-width:3.6}.hero .sw4{stroke-width:4}.hero .sw44{stroke-width:4.4}.hero .sw45{stroke-width:4.5}.hero .sw5{stroke-width:5}.hero .sw55{stroke-width:5.5}
@media (max-width:340px){.hero[data-spot]{width:112px;height:78px}}
.console .empty{display:flex;flex-direction:column;align-items:center;margin:8px 0 16px;padding:20px 16px 8px;text-align:center;background:var(--surface);border-radius:16px}
.console .empty .hero{margin-bottom:8px}
.console .empty p{margin:0 0 8px}
.console .checkup{display:flex;flex-wrap:wrap;align-items:center;gap:4px 20px}
.console .checkup .hero{flex:0 0 auto;margin:0}
.console .checkup .txt{flex:1 1 220px;min-width:0}
.console .checkup h2{margin:0 0 4px}
.console .checkup ul{margin:8px 0 0}
.console .checkup li{padding:6px 0;font-size:.9rem}
`

// spotBase is the soft backdrop and ground shadow every scene sits on.
const spotBase = `<ellipse class="sp-bl" cx="80" cy="58" rx="68" ry="46"/><ellipse class="sp-sh" cx="80" cy="104" rx="42" ry="4"/>`

// spotScenes are the illustrations of the hosted pages' states, drawn on a
// 160x112 canvas in one style: theme-coloured cards, one gradient accent object,
// 2.5 to 3 round strokes. Static markup, no text, aria-hidden by heroSVG,
// classes of spotCSS only. The names are the hero names of the page templates
// (<!--hero:name-->); heroSVG prefers a scene to the tile glyph of the same name.
var spotScenes = map[string]string{ // #nosec G101 -- SVG path data, no credentials
	// sign-in, step-up and password reset
	"lock": `<rect class="sp-c" x="38" y="14" width="84" height="80" rx="12"/><rect class="sp-s" x="50" y="66" width="60" height="9" rx="4.5"/><rect class="sp-s" x="50" y="80" width="38" height="8" rx="4"/><path class="sp-a" d="M68 38v-5a12 12 0 0 1 24 0v5"/><rect class="sp-g" x="62" y="38" width="36" height="25" rx="7"/><circle class="sp-w" cx="80" cy="48.5" r="3.6"/><path class="sp-wl sw26" d="M80 52v5"/>`,
	// sign-in success, approved sign-in, confirmed email
	"check": `<circle class="sp-g" cx="80" cy="54" r="30"/><path class="sp-wl draw sw5" d="M66 55l9 9 18-20"/><circle class="sp-ring sw15" cx="80" cy="54" r="40" stroke-dasharray="2 7" stroke-linecap="round"/><path class="sp-a sw24" d="M126 24v8M122 28h8M30 26l5 5M35 26l-5 5"/><circle class="sp-ok" cx="132" cy="74" r="3"/><circle class="sp-g" cx="30" cy="76" r="3.4"/><circle class="sp-ok" cx="44" cy="90" r="2.4"/>`,
	// consent: the app asks, the shield guards
	"shield-check": `<rect class="sp-c" x="20" y="22" width="76" height="62" rx="10"/><rect class="sp-s" x="30" y="34" width="38" height="7" rx="3.5"/><rect class="sp-s" x="30" y="48" width="54" height="7" rx="3.5"/><rect class="sp-s" x="30" y="62" width="28" height="7" rx="3.5"/><path class="sp-gs" d="M112 20l24 8v19c0 15-10 26-24 33-14-7-24-18-24-33V28l24-8Z"/><path class="sp-wl sw4" d="M101 50l8 8 14-16"/>`,
	// two-step verification: code on a phone, a timer beside it
	"shield-code": `<rect class="sp-c" x="46" y="12" width="56" height="88" rx="10"/><rect class="sp-s" x="52" y="24" width="44" height="62" rx="5"/><rect class="sp-g" x="57" y="40" width="10" height="13" rx="3"/><rect class="sp-g" x="69" y="40" width="10" height="13" rx="3"/><rect class="sp-g" x="81" y="40" width="10" height="13" rx="3"/><rect class="sp-m" x="57" y="58" width="10" height="13" rx="3"/><rect class="sp-m" x="69" y="58" width="10" height="13" rx="3"/><rect class="sp-m" x="81" y="58" width="10" height="13" rx="3"/><circle class="sp-c" cx="114" cy="36" r="17"/><circle class="sp-ring sw35" cx="114" cy="36" r="10"/><circle class="sp-a sw35" cx="114" cy="36" r="10" pathLength="100" stroke-dasharray="70 100" transform="rotate(-90 114 36)"/>`,
	// passkey sign-in and add
	"fingerprint": `<rect class="sp-c" x="42" y="12" width="76" height="88" rx="14"/><g transform="translate(80 54) scale(1.3) translate(-32 -32)"><path class="sp-a sw24" d="M18 32c1-9 7-15 14-15s13 6 14 15"/><path class="sp-a sw24" d="M22 41c0-8 4-14 10-14s10 6 10 14"/><path class="sp-a sw24" d="M27 46c0-6 2-10 5-10s5 4 5 8"/><path class="sp-a sw24" d="M32 47v-8"/></g><circle class="sp-gs" cx="118" cy="86" r="15"/><circle class="sp-wl sw26" cx="114" cy="86" r="4"/><path class="sp-wl sw26" d="M118 86h9M124 86v4"/>`,
	// email sent, email confirmation
	"envelope": `<rect class="sp-c" x="30" y="30" width="96" height="62" rx="10"/><path class="sp-l" d="M35 38l43 31 43-31"/><rect class="sp-s" x="44" y="74" width="30" height="6" rx="3"/><circle class="sp-gs" cx="122" cy="34" r="12"/><path class="sp-wl sw36" d="M116 34h.01M122 34h.01M128 34h.01"/>`,
	// signed out
	"door": `<rect class="sp-c" x="38" y="14" width="56" height="86" rx="6"/><path class="sp-g" d="M48 22l32 7v58l-32 7Z"/><circle class="sp-w" cx="72" cy="58" r="2.8"/><path class="sp-a" d="M102 58h24M118 48l10 10-10 10"/>`,
	// device approval: the terminal asks, the phone answers
	"devices": `<rect class="sp-c" x="18" y="24" width="82" height="54" rx="7"/><rect class="sp-s" x="26" y="32" width="66" height="38" rx="3"/><rect class="sp-g" x="38" y="46" width="42" height="10" rx="3"/><path class="sp-l" d="M10 86h98"/><rect class="sp-c" x="108" y="38" width="36" height="62" rx="8"/><rect class="sp-s" x="113" y="47" width="26" height="42" rx="3"/><circle class="sp-ok" cx="126" cy="62" r="8"/><path class="sp-wl sw26" d="M122 62l3 3 5-6"/>`,
	// pending approval on another device
	"bell": `<path class="sp-g" d="M80 18a21 21 0 0 0-21 21v14l-8 14h58l-8-14V39a21 21 0 0 0-21-21Z"/><path class="sp-g" d="M71 83a9 9 0 0 0 18 0Z"/><path class="sp-a sw24" d="M32 46a30 30 0 0 1 9-20M128 46a30 30 0 0 0-9-20M22 54a40 40 0 0 1 6-28M138 54a40 40 0 0 0-6-28"/>`,
	// neutral notice and a denied request
	"compass": `<rect class="sp-c" x="38" y="16" width="84" height="76" rx="12"/><circle class="sp-g" cx="80" cy="46" r="17"/><path class="sp-wl sw34" d="M80 45v11"/><circle class="sp-w" cx="80" cy="37" r="2.2"/><rect class="sp-s" x="52" y="72" width="56" height="7" rx="3.5"/>`,
	"denied":  `<rect class="sp-c" x="38" y="16" width="84" height="76" rx="12"/><circle class="sp-er" cx="80" cy="46" r="18"/><path class="sp-wl sw4" d="M73 39l14 14M87 39L73 53"/><rect class="sp-s" x="52" y="72" width="56" height="7" rx="3.5"/>`,
	// errors
	"alert":          `<path class="sp-wn sp-wnj" d="M80 18l46 74H34Z"/><path class="sp-wl sw44" d="M80 46v22"/><circle class="sp-w" cx="80" cy="79" r="3.6"/>`,
	"locked":         `<rect class="sp-wn" x="54" y="48" width="52" height="42" rx="10"/><path class="sp-wnl sw55" d="M64 48V40a16 16 0 0 1 32 0v8"/><circle class="sp-w" cx="80" cy="64" r="5.4"/><path class="sp-wl sw34" d="M80 67v10"/><circle class="sp-c" cx="116" cy="28" r="16"/><path class="sp-l" d="M116 18v10l7 4"/>`,
	"expired":        `<circle class="sp-c" cx="80" cy="56" r="34"/><circle class="sp-wnr sw45" cx="80" cy="56" r="34" pathLength="100" stroke-dasharray="74 100" transform="rotate(-90 80 56)"/><path class="sp-l" d="M80 36v21l14 8"/><circle class="sp-wn" cx="80" cy="57" r="3"/><path class="sp-wnl sw3" d="M122 84l10 10M132 84l-10 10"/>`,
	"invalid-client": `<rect class="sp-c" x="28" y="20" width="104" height="72" rx="12"/><path class="sp-s" d="M28 32a12 12 0 0 1 12-12h80a12 12 0 0 1 12 12v8H28Z"/><circle class="sp-m" cx="40" cy="30" r="2.6"/><circle class="sp-m" cx="49" cy="30" r="2.6"/><circle class="sp-m" cx="58" cy="30" r="2.6"/><circle class="sp-gs" cx="80" cy="66" r="19"/><path class="sp-wl sw34" d="M73.5 60.5a7 7 0 1 1 9.5 6.5c-2 1-3 2.2-3 4.5"/><circle class="sp-w" cx="80" cy="78" r="2.2"/>`,
	// empty states
	"no-devices":  `<rect class="sp-d" x="22" y="24" width="76" height="50" rx="7"/><path class="sp-d" d="M12 84h96"/><rect class="sp-d" x="108" y="38" width="34" height="58" rx="8"/><circle class="sp-gs" cx="122" cy="30" r="11"/><path class="sp-wl sw3" d="M122 25v10M117 30h10"/>`,
	"no-agents":   `<rect class="sp-d" x="40" y="34" width="80" height="58" rx="16"/><path class="sp-d" d="M80 34V20M26 56v14M134 56v14"/><circle class="sp-d" cx="80" cy="16" r="4"/><path class="sp-d" d="M64 76h32"/><circle class="sp-m" cx="64" cy="58" r="5"/><circle class="sp-m" cx="96" cy="58" r="5"/><circle class="sp-gs" cx="124" cy="30" r="11"/><path class="sp-wl sw3" d="M124 25v10M119 30h10"/>`,
	"no-apps":     `<rect class="sp-d" x="30" y="20" width="44" height="34" rx="9"/><rect class="sp-d" x="86" y="20" width="44" height="34" rx="9"/><rect class="sp-d" x="30" y="62" width="44" height="34" rx="9"/><rect class="sp-g" x="86" y="62" width="44" height="34" rx="9"/><path class="sp-wl sw34" d="M108 72v14M101 79h14"/>`,
	"no-passkeys": `<path class="sp-d" d="M50 62c1-14 11-24 23-24s22 10 23 24M58 74c0-10 6-18 15-18s15 8 15 18M66 86c0-7 3-12 7-12s7 5 7 11"/><circle class="sp-d" cx="124" cy="46" r="10"/><path class="sp-d" d="M124 56v22M124 66h8M124 74h6"/><circle class="sp-gs" cx="40" cy="30" r="11"/><path class="sp-wl sw3" d="M40 25v10M35 30h10"/>`,
	// security checkup: a score ring around a shield. {{.Score}} is the account view's 0 to 100.
	"checkup-ok":   `<circle class="sp-ring" cx="80" cy="56" r="38"/><circle class="sp-okr" cx="80" cy="56" r="38" pathLength="100" stroke-dasharray="{{.Score}} 100" transform="rotate(-90 80 56)"/><path class="sp-okl" d="M80 36l15 5.5v12c0 10-6.5 16-15 20-8.5-4-15-10-15-20v-12Z"/><path class="sp-okl" d="M73 55l5 5 9-10"/>`,
	"checkup-warn": `<circle class="sp-ring" cx="80" cy="56" r="38"/><circle class="sp-wnr" cx="80" cy="56" r="38" pathLength="100" stroke-dasharray="{{.Score}} 100" transform="rotate(-90 80 56)"/><path class="sp-wnl" d="M80 36l15 5.5v12c0 10-6.5 16-15 20-8.5-4-15-10-15-20v-12Z"/><path class="sp-wnl" d="M80 47v9"/><circle class="sp-wn" cx="80" cy="63" r="2.2"/>`,
}

// stateHeroes are the scenes of lists and the checkup. Unlike the heroes of
// the step, notice and error pages, which give way to a realm logo (branding), they
// are content of the page and are always shown.
var stateHeroes = map[string]bool{
	"no-devices": true, "no-agents": true, "no-apps": true, "no-passkeys": true,
	"checkup-ok": true, "checkup-warn": true,
}

// spotSVG renders the scene called name, or "" when there is none. The svg keeps
// class "hero" (themeCSS sizes and hides it like the tile illustrations) and is
// told apart by data-spot.
func spotSVG(name string) string {
	s, ok := spotScenes[name]
	if !ok {
		return ""
	}
	return `<svg class="hero" data-spot="` + name + `" viewBox="0 0 160 112" aria-hidden="true" focusable="false"><defs><linearGradient id="hg" x1="0" y1="0" x2="1" y2="1"><stop class="hs1" offset="0"/><stop class="hs2" offset=".6"/><stop class="hs3" offset="1"/></linearGradient></defs>` +
		spotBase + s + `</svg>`
}

// pageArt picks the illustration of an error or notice page from what the page
// says. It looks at the untranslated title and message, so it does not depend on
// the page language.
func pageArt(status int, title, msg string) string {
	switch {
	case status == 429 || strings.Contains(msg, "Too many") || title == "Too many sessions":
		return "locked"
	case msg == "Invalid client." || msg == "Invalid redirect URI.":
		return "invalid-client"
	case strings.Contains(msg, "expired"):
		return "expired"
	case status >= 400:
		return "alert"
	}
	switch title {
	case "Signed out":
		return "door"
	case "Check your email":
		return "envelope"
	case "Password updated", "Email confirmed", "Email address changed":
		return "check"
	}
	return "compass"
}
