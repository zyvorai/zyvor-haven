// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import (
	"regexp"
	"strings"
)

// themeMarker is where a page template wants the shared theme. withTheme
// replaces it with the one nonce'd <style> block; a template without it fails
// at start-up (template.Must), so no page can ship with its own look.
const themeMarker = "<!--theme-->"

// themeCSS is the single stylesheet of every server-rendered page: a calm,
// typographic, single-column look in light and dark with a frosted card over a
// slowly drifting gradient mesh. System fonts only, no external resources, no
// images, nothing but CSS (transform/opacity animations, off under
// prefers-reduced-motion). Pages style bare elements plus a few classes (.sub,
// .err, .ok, .warn, .code, .row, .deny, .secondary, .fed, .wide, .item, .hero);
// keep new pages to those.
const themeCSS = `
:root{color-scheme:light dark;--bg:#fff;--card:#fff;--glass:rgba(255,255,255,.74);--edge:rgba(0,0,0,.08);--surface:#f5f5f7;--field:#fff;--text:#1d1d1f;--muted:#6e6e73;--line:#d2d2d7;--link:#0066cc;--accent:#0071e3;--accent-h:#0077ed;--accent-a:#006edb;--on-accent:#fff;--err:#e30000;--ok:#1d7a3a;--warn:#8a5000;--ring:rgba(0,113,227,.25);--t1:#1d1d1f;--t2:#0066cc;--g1:#2997ff;--g2:#0071e3;--g3:#0058c8;--shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.06),0 24px 64px rgba(0,60,140,.10);--m1:rgba(0,113,227,.16);--m2:rgba(41,151,255,.14);--m3:rgba(0,113,227,.10);--m4:rgba(41,151,255,.10)}
@media (prefers-color-scheme:dark){:root{--bg:#000;--card:#1d1d1f;--glass:rgba(29,29,31,.72);--edge:rgba(255,255,255,.1);--surface:#2a2a2d;--field:rgba(0,0,0,.5);--text:#f5f5f7;--muted:#86868b;--line:#424245;--link:#2997ff;--err:#ff453a;--ok:#30d158;--warn:#ffd60a;--ring:rgba(41,151,255,.35);--t1:#f5f5f7;--t2:#2997ff;--shadow:0 1px 2px rgba(0,0,0,.4),0 12px 32px rgba(0,0,0,.5),0 32px 80px rgba(0,40,100,.35);--m1:rgba(41,151,255,.34);--m2:rgba(0,113,227,.32);--m3:rgba(41,151,255,.22);--m4:rgba(0,113,227,.18)}}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font:17px/1.47 -apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display","Helvetica Neue",Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;letter-spacing:-.022em;overflow-x:hidden}
body::before{content:"";position:fixed;inset:-25%;z-index:-1;pointer-events:none;background:radial-gradient(40% 40% at 22% 24%,var(--m1),transparent 70%),radial-gradient(38% 42% at 80% 18%,var(--m2),transparent 70%),radial-gradient(44% 40% at 70% 82%,var(--m3),transparent 70%),radial-gradient(34% 34% at 14% 80%,var(--m4),transparent 70%);animation:drift 32s ease-in-out infinite alternate;will-change:transform}
@keyframes drift{from{transform:translate3d(-2%,-1%,0) rotate(0deg) scale(1)}to{transform:translate3d(2%,2%,0) rotate(6deg) scale(1.08)}}
[hidden]{display:none!important}
main{width:min(440px,calc(100% - 24px));margin:max(20px,8vh) auto 48px;padding:40px 32px 36px;background:var(--card);border:1px solid var(--edge);border-radius:28px;box-shadow:var(--shadow);animation:rise .25s ease-out backwards}
@supports ((-webkit-backdrop-filter:blur(1px)) or (backdrop-filter:blur(1px))){main{background:var(--glass);-webkit-backdrop-filter:blur(28px) saturate(170%);backdrop-filter:blur(28px) saturate(170%)}}
main.wide{width:min(600px,calc(100% - 24px))}
@keyframes rise{from{opacity:0;transform:translateY(8px)}}
.hero{display:block;width:72px;height:72px;margin:0 auto 20px;overflow:visible;filter:drop-shadow(0 8px 18px rgba(0,113,227,.35))}
.hero .tile{fill:url(#hg)}
.hero .hs1{stop-color:var(--g1)}.hero .hs2{stop-color:var(--g2)}.hero .hs3{stop-color:var(--g3)}
.hero .gl{fill:none;stroke:#fff;stroke-width:2.5;stroke-linecap:round;stroke-linejoin:round}
.hero .gf{fill:#fff;stroke:none}
.hero .gs{fill:#fff;stroke:#fff;stroke-width:3;stroke-linejoin:round}
.hero .shine{fill:#fff;opacity:.16}
.hero .draw{stroke-dasharray:90;stroke-dashoffset:0;animation:draw .8s .2s ease-out backwards}
@keyframes draw{from{stroke-dashoffset:90}}
h1{margin:0 0 12px;font-size:clamp(1.75rem,1.3rem + 1.8vw,2.25rem);line-height:1.12;font-weight:600;letter-spacing:-.025em;text-align:center;overflow-wrap:anywhere;text-wrap:balance;color:var(--text)}
h1.long{font-size:clamp(1.45rem,1.1rem + 1.5vw,1.85rem)}
h1.xlong{font-size:clamp(1.3rem,1rem + 1.2vw,1.5rem)}
@supports ((-webkit-background-clip:text) or (background-clip:text)){h1{background:linear-gradient(115deg,var(--t1) 35%,var(--t2) 100%);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}}
h1+.sub{text-align:center}
h2{font-size:1.3rem;line-height:1.2;font-weight:600;letter-spacing:-.02em;margin:40px 0 12px}
p{margin:0 0 16px;overflow-wrap:anywhere}
strong{font-weight:600}
.sub{color:var(--muted);font-size:.9rem;line-height:1.45;letter-spacing:-.016em}
a{color:var(--link);text-decoration:none}
a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible{outline:none;box-shadow:0 0 0 4px var(--ring)}
label{display:block;margin:20px 0 6px;font-size:.88rem;color:var(--muted);letter-spacing:-.01em}
input{display:block;width:100%;height:48px;padding:0 16px;font:inherit;color:var(--text);background:var(--field);border:1px solid var(--line);border-radius:12px;letter-spacing:-.01em;transition:border-color .15s,box-shadow .15s;-webkit-appearance:none;appearance:none}
input::placeholder{color:var(--muted);opacity:.8}
input:hover{border-color:var(--muted)}
input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 4px var(--ring)}
input[type=hidden]{display:none}
input[type=checkbox]{flex:0 0 auto;width:20px;height:20px;margin:0 10px 0 0;padding:0;accent-color:var(--accent);-webkit-appearance:auto;appearance:auto}
label.check{display:flex;align-items:center;color:var(--text);cursor:pointer}
label.check.scope{align-items:flex-start;margin:0;font-size:1rem}
label.check.scope input{margin-top:2px}
label.check input:disabled{cursor:default}
input[name=code],input[name=user_code]{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:1.3rem;letter-spacing:.18em;text-align:center}
input[name=user_code]{text-transform:uppercase}
button{position:relative;display:block;width:100%;min-height:48px;margin-top:24px;padding:0 20px;font:inherit;font-weight:400;letter-spacing:-.01em;color:var(--on-accent);background:var(--accent);border:1px solid transparent;border-radius:980px;cursor:pointer;transition:background-color .15s,border-color .15s,box-shadow .15s,transform .12s}
button:hover{background:var(--accent-h)}
button:active{background:var(--accent-a);transform:scale(.985)}
button:disabled,button[aria-busy=true]{cursor:progress;color:transparent;opacity:.85}
button:disabled::after,button[aria-busy=true]::after{content:"";position:absolute;top:50%;left:50%;width:20px;height:20px;margin:-10px 0 0 -10px;border:2px solid rgba(255,255,255,.4);border-top-color:var(--on-accent);border-radius:50%;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
button+button{margin-top:12px}
button.deny,button.secondary,#pkform button,button[value=deny],form.row button,div.row>button+button{color:var(--link);background:transparent;border-color:var(--line)}
button.deny:hover,button.secondary:hover,#pkform button:hover,button[value=deny]:hover,form.row button:hover{background:var(--surface)}
button.deny:active,button.secondary:active,#pkform button:active,button[value=deny]:active,form.row button:active{background:var(--line)}
button.deny:disabled::after,button.secondary:disabled::after,#pkform button:disabled::after{border-color:var(--line);border-top-color:var(--link)}
a.fed{display:flex;align-items:center;justify-content:center;min-height:48px;margin-top:12px;padding:0 20px;color:var(--link);border:1px solid var(--line);border-radius:980px;transition:background-color .15s}
a.fed:hover{background:var(--surface);text-decoration:none}
form+form{margin-top:32px}
form~p.sub{margin:20px 0 0;text-align:center}
.err{color:var(--err);font-size:.92rem;line-height:1.45;margin:12px 0}
h1+.err,h1+.sub+.err{text-align:center}
.ok{color:var(--ok);font-size:.92rem;margin:12px 0}
.warn{margin:24px 0;padding:14px 16px;background:var(--surface);border:1px solid var(--line);border-radius:14px;font-size:.9rem;line-height:1.45}
div.row{display:flex;gap:12px;align-items:stretch}
div.row>form{flex:1;min-width:0;margin-top:0}
div.row>form button{margin-top:0}
div.row>input{flex:1;min-width:0}
div.row>button{flex:0 0 auto;width:auto;margin-top:0}
form.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0}
form.row+form.row{margin-top:8px}
form.row input{flex:1 1 12rem;width:auto;min-width:0}
form.row button{flex:0 0 auto;width:auto;margin-top:0}
ul{list-style:none;margin:0 0 16px;padding:0;border-top:1px solid var(--line)}
li{padding:12px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
.item{padding:16px 0;border-top:1px solid var(--line)}
.item p{margin:0 0 12px}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88em;letter-spacing:0}
code{padding:1px 6px;background:var(--surface);border-radius:6px;word-break:break-all}
pre{margin:16px 0;padding:16px;background:var(--surface);border-radius:14px;font-size:1.1rem;line-height:1.9;letter-spacing:.12em;text-align:center;white-space:pre-wrap;overflow-wrap:anywhere}
.code{margin:16px 0;padding:18px 12px;font:600 1.75rem/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.2em;text-align:center;background:var(--surface);border:1px solid var(--line);border-radius:14px;overflow-wrap:anywhere}
blockquote{margin:12px 0;padding-block:4px;padding-inline:16px 0;border-inline-start:3px solid var(--line);color:var(--muted);overflow-wrap:anywhere}
dl{margin:16px 0;font-size:.9rem}
dt{color:var(--muted);margin-top:12px;font-size:.82rem}
dd{margin:2px 0 0;overflow-wrap:anywhere}
.logo{display:block;max-width:100%;height:auto;margin:0 auto 20px}
.clogo{display:block;width:72px;height:72px;margin:0 auto 20px;object-fit:contain;border-radius:18px}
.logo-dark{display:none}
@media (prefers-color-scheme:dark){.logo-light{display:none}.logo-dark{display:block}}
.legal{display:flex;flex-wrap:wrap;justify-content:center;gap:4px 20px;margin-top:32px;font-size:.82rem}
.by{display:flex;align-items:center;justify-content:center;gap:8px;margin:28px 0 0;color:var(--muted);font-size:.78rem;line-height:1;letter-spacing:0}
.by svg{width:16px;height:16px;flex:0 0 auto}
.by .bs1{stop-color:var(--g1)}.by .bs2{stop-color:var(--g2)}
.by .bm{fill:url(#bg)}
strong{unicode-bidi:isolate}
code,pre,.code,input[name=code],input[name=user_code],input[type=email],input[type=password]{direction:ltr;unicode-bidi:isolate}
:lang(hi),:lang(hi) :not(code):not(pre):not(.code):not(input){letter-spacing:0}
:lang(hi) h1{line-height:1.35}

.tile{display:flex;align-items:center;justify-content:center;width:72px;height:72px;margin:0 auto 20px;border-radius:20px;color:#fff;font:600 2rem/1 -apple-system,BlinkMacSystemFont,"SF Pro Display","Helvetica Neue",Arial,sans-serif;letter-spacing:0;background:linear-gradient(135deg,var(--g1),var(--g2) 60%,var(--g3));box-shadow:0 8px 22px rgba(0,113,227,.35),inset 0 1px 0 rgba(255,255,255,.35);-webkit-user-select:none;user-select:none}
.tile.h1{background:linear-gradient(135deg,#5ac8fa,#0071e3)}.tile.h2{background:linear-gradient(135deg,#34c759,#0a9d8f)}.tile.h3{background:linear-gradient(135deg,#2997ff,#0058c8)}.tile.h4{background:linear-gradient(135deg,#64a8f0,#1d4f9c)}.tile.h5{background:linear-gradient(135deg,#0071e3,#0a3d8f)}
.pw{position:relative}
.pw input{padding-inline-end:5.5rem}
button.reveal{position:absolute;inset-block:5px;inset-inline-end:5px;width:auto;min-height:0;margin:0;padding:0 14px;font-size:.9rem;color:var(--link);background:transparent;border-color:transparent;border-radius:8px}
button.reveal:hover{background:var(--surface)}
button.reveal[aria-pressed=true]{background:var(--surface);border-color:var(--line)}
button.reveal:active{transform:none}
.caps{margin:8px 0 0;font-size:.85rem;color:var(--warn)}
.caps:empty{margin:0}
.or{display:flex;align-items:center;gap:12px;margin:20px 0 4px;color:var(--muted);font-size:.82rem}
.or::before,.or::after{content:"";flex:1;height:1px;background:var(--line)}
.sub.hint{margin:12px 0 0;text-align:center}
.skip{position:absolute;left:-9999px;top:8px;z-index:9;padding:8px 14px;background:var(--card);color:var(--link);border-radius:10px}
.skip:focus{left:8px}
#pkform:not([hidden])~form button[type=submit]{color:var(--link);background:transparent;border-color:var(--line)}
#pkform:not([hidden])~form button[type=submit]:hover{background:var(--surface)}
#pkform:not([hidden]){margin:0 0 4px}
#pkform:not([hidden]) button{margin-top:20px;color:var(--on-accent);background:var(--accent);border-color:transparent}
#pkform:not([hidden]) button:hover{background:var(--accent-h)}
input[aria-invalid=true]{border-color:var(--err)}
@media (prefers-color-scheme:dark){main{box-shadow:var(--shadow),0 0 90px rgba(41,151,255,.22)}}
@media (max-width:480px){main{padding:32px 20px 28px;border-radius:24px;margin-top:12px}}
@media (max-width:340px){main{padding:28px 14px 24px}h1{font-size:1.5rem}h1.long{font-size:1.35rem}h1.xlong{font-size:1.2rem}.tile,.clogo{width:60px;height:60px;font-size:1.6rem}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{transition:none!important;animation:none!important}}
@media (forced-colors:active){body::before{display:none}main{background:Canvas;border:1px solid CanvasText;box-shadow:none;-webkit-backdrop-filter:none;backdrop-filter:none}h1{background:none;-webkit-text-fill-color:CanvasText;color:CanvasText}.hero{filter:none;forced-color-adjust:none}.hero .tile{fill:Canvas;stroke:CanvasText}.hero .gl{stroke:CanvasText}.hero .gf{fill:CanvasText}.hero .shine{display:none}button{background:ButtonFace;color:ButtonText;border-color:ButtonText}input{border-color:CanvasText}a{color:LinkText}}
`

// byMark is the Haven mark of the "Secured by Haven" footer: static markup,
// aria-hidden, coloured by classes of themeCSS (no inline style, no image).
const byMark = `<svg viewBox="0 0 64 64" aria-hidden="true" focusable="false"><defs><linearGradient id="bg" x1="12" y1="4" x2="52" y2="60" gradientUnits="userSpaceOnUse"><stop class="bs1" offset="0"/><stop class="bs2" offset="1"/></linearGradient></defs><path class="bm" fill-rule="evenodd" stroke="url(#bg)" stroke-width="3" stroke-linejoin="round" d="M32 3 54 10.5V30C54 44.5 44.5 54.5 32 61 19.5 54.5 10 44.5 10 30V10.5ZM32 20.5a7.5 7.5 0 0 1 3.6 14.1L37.8 47H26.2l2.2-12.4A7.5 7.5 0 0 1 32 20.5Z"/></svg>`

// byFooter is the discreet footer of every page; a page that has opted in to
// translation says it in the page language.
const (
	byFooter    = `<div class="by">` + byMark + `<span>Secured by Haven</span></div>`
	byFooterLoc = `<div class="by">` + byMark + `<span>{{$.L.T "Secured by Haven"}}</span></div>`
)

// themeStyle is the full nonce'd style element injected into every page.
const themeStyle = `<style nonce="{{.Nonce}}">` + themeCSS + spotCSS + consoleCSS + `</style>`

// locMarker, written <html<!--loc-->>, opts a page into language and branding
// (ui.go). Its data must then have a field L of type Loc.
const locMarker = "<!--loc-->"

const (
	locAttrs = ` lang="{{$.L.Lang}}"{{if $.L.RTL}} dir="rtl"{{end}}`
	// The realm's accent colours follow the theme inside the same element.
	locStyle  = `<style nonce="{{.Nonce}}">` + themeCSS + spotCSS + consoleCSS + `{{$.L.CSS}}</style>`
	locFooter = `{{with $.L.Links}}<footer class="legal">{{range .}}<a href="{{.URL}}" rel="noopener noreferrer">{{.Label}}</a>{{end}}</footer>{{end}}` + byFooterLoc + `</main>`
)

// heroGlyphs are the illustrations, drawn on a 64x64 tile in one style
// (rounded 2.5 strokes, white glyph on a gradient tile with a soft glow). They
// are static markup, aria-hidden, and use classes from themeCSS only.
var heroGlyphs = map[string]string{ // #nosec G101 -- SVG path data, no credentials
	"haven":        `<path class="gs" fill-rule="evenodd" transform="translate(32 32.5) scale(.64) translate(-32 -32)" d="M32 3 54 10.5V30C54 44.5 44.5 54.5 32 61 19.5 54.5 10 44.5 10 30V10.5ZM32 20.5a7.5 7.5 0 0 1 3.6 14.1L37.8 47H26.2l2.2-12.4A7.5 7.5 0 0 1 32 20.5Z"/>`,
	"lock":         `<rect class="gl" x="19" y="29" width="26" height="19" rx="6"/><path class="gl" d="M24 29v-5a8 8 0 0 1 16 0v5"/><circle class="gf" cx="32" cy="37.5" r="2.6"/><path class="gl" d="M32 40v4"/>`,
	"fingerprint":  `<path class="gl" d="M18 32c1-9 7-15 14-15s13 6 14 15"/><path class="gl" d="M22 41c0-8 4-14 10-14s10 6 10 14"/><path class="gl" d="M27 46c0-6 2-10 5-10s5 4 5 8"/><path class="gl" d="M32 47v-8"/>`,
	"shield-code":  `<path class="gl" d="M32 15l14 5v10c0 9-6 15-14 19-8-4-14-10-14-19V20z"/><circle class="gf" cx="25" cy="31" r="1.8"/><circle class="gf" cx="32" cy="31" r="1.8"/><circle class="gf" cx="39" cy="31" r="1.8"/>`,
	"shield-check": `<path class="gl" d="M32 15l14 5v10c0 9-6 15-14 19-8-4-14-10-14-19V20z"/><path class="gl" d="M25.5 32l4.5 4.5 8.5-9"/>`,
	"envelope":     `<rect class="gl" x="15" y="21" width="34" height="23" rx="6"/><path class="gl" d="M18 25l14 11 14-11"/>`,
	"door":         `<path class="gl" d="M27 18h-7a2 2 0 0 0-2 2v24a2 2 0 0 0 2 2h7"/><path class="gl" d="M31 32h18M43 26l6 6-6 6"/>`,
	"devices":      `<rect class="gl" x="13" y="21" width="28" height="19" rx="3.5"/><path class="gl" d="M10 46h34"/><rect class="gl" x="44" y="29" width="9" height="17" rx="2.5"/>`,
	"person":       `<circle class="gl" cx="32" cy="25" r="8"/><path class="gl" d="M18 47c1-9 7-13 14-13s13 4 14 13"/>`,
	"bell":         `<path class="gl" d="M32 17a9 9 0 0 0-9 9v7l-3 5h24l-3-5v-7a9 9 0 0 0-9-9z"/><path class="gl" d="M28 44a4 4 0 0 0 8 0"/>`,
	"compass":      `<circle class="gl" cx="32" cy="32" r="14"/><path class="gl" d="M38.5 25.5l-3.5 9-9 3.5 3.5-9z"/>`,
	"alert":        `<path class="gl" d="M32 16l16 28H16z"/><path class="gl" d="M32 26v8"/><circle class="gf" cx="32" cy="39" r="1.8"/>`,
	"check":        `<circle class="gl draw" cx="32" cy="32" r="14"/><path class="gl draw" d="M25.5 32.5l5 5 9-10"/>`,
}

// Long headings get a smaller size (h1.long, h1.xlong in themeCSS) so a title
// such as "Allow access to Acme Corp" stays on fewer lines; text-wrap:balance
// evens out what still wraps. The class is chosen from the length of the text
// in bytes, which over-counts non-Latin scripts and so errs on the small side.
var h1RE = regexp.MustCompile(`<h1>\{\{([^{}]*)\}\}</h1>`)

var heroMarkerRE = regexp.MustCompile(`<!--hero:([a-z-]+)-->`)

// <!--chero:name--> is a hero that gives way to the logo of the client the page
// is about (Loc.ClientLogo), when it has one: the application's own mark is the
// better illustration of "sign in to it" than the generic one.
var cheroMarkerRE = regexp.MustCompile(`<!--chero:([a-z-]+)-->`)

// heroSVG renders the named illustration; it panics on an unknown name (only
// reachable from package-level template initialisers).
func heroSVG(name string) string {
	if s := spotSVG(name); s != "" {
		return s
	}
	g, ok := heroGlyphs[name]
	if !ok {
		panic("oidc: unknown hero " + name)
	}
	return `<svg class="hero" viewBox="0 0 64 64" aria-hidden="true" focusable="false"><defs><linearGradient id="hg" x1="0" y1="0" x2="1" y2="1"><stop class="hs1" offset="0"/><stop class="hs2" offset=".6"/><stop class="hs3" offset="1"/></linearGradient></defs>` +
		`<rect class="tile" x="2" y="2" width="60" height="60" rx="17"/><path class="shine" d="M19 2h26a17 17 0 0 1 17 17v2C46 24 22 22 2 14v-2A10 10 0 0 1 12 2z"/>` + g + `</svg>`
}

// heroForBody picks the illustration of a step page from its (static) body.
func heroForBody(body string) string {
	switch {
	case strings.Contains(body, `data-pk=`):
		return "fingerprint"
	case strings.Contains(body, "consent_decision"), strings.Contains(body, "grant_id"):
		return "shield-check"
	case strings.Contains(body, `name="email"`), strings.Contains(body, "new email address"):
		return "envelope"
	case strings.Contains(body, "mfa_token"), strings.Contains(body, `name="code"`), strings.Contains(body, "recovery codes"):
		return "shield-code"
	}
	return "lock"
}

// withTheme injects the shared theme at themeMarker and expands every
// <!--hero:name--> marker. It panics when the theme marker is missing (called
// from package-level template.Must initialisers).
func withTheme(src string) string {
	if !strings.Contains(src, themeMarker) {
		panic("oidc: page template lacks " + themeMarker)
	}
	style, opted := themeStyle, strings.Contains(src, locMarker)
	if opted {
		style = locStyle
		src = strings.Replace(src, locMarker, locAttrs, 1)
		src = strings.Replace(src, "</main>", locFooter, 1)
	} else {
		src = strings.Replace(src, "</main>", byFooter+"</main>", 1)
	}
	src = strings.Replace(src, themeMarker, style, 1)
	src = h1RE.ReplaceAllString(src, `{{$$h1 := ${1}}}<h1{{if gt (len $$h1) 26}} class="xlong"{{else if gt (len $$h1) 17}} class="long"{{end}}>{{$$h1}}</h1>`)
	src = cheroMarkerRE.ReplaceAllStringFunc(src, func(m string) string {
		hero := "<!--hero:" + cheroMarkerRE.FindStringSubmatch(m)[1] + "-->"
		if opted {
			return `{{if $.L.ClientLogo}}{{$.L.ClientLogo}}{{else}}` + hero + `{{end}}`
		}
		return hero
	})
	return heroMarkerRE.ReplaceAllStringFunc(src, func(m string) string {
		name := heroMarkerRE.FindStringSubmatch(m)[1]
		svg := heroSVG(name)
		if opted && !stateHeroes[name] { // a realm logo takes the illustration's place
			return `{{if $.L.Logo}}{{$.L.Logo}}{{else}}` + svg + `{{end}}`
		}
		return svg
	})
}

// consoleCSS styles the account console (account_ui.go): a sticky 44px top
// navigation bar (no script: the phone menu is a CSS-only checkbox toggle)
// above a single content column that works down to 320px. Page rules are
// scoped to main.console, the bar's to .topnav.
const consoleCSS = `
.console .next{border-color:var(--accent);background:linear-gradient(135deg,var(--m1),var(--m2))}
.console .next ul.steps{margin:12px 0 0;border:0}
.console .next li{padding:0;border:0}
.console .next li+li{margin-top:8px}
.console .next li a{display:flex;flex-direction:column;gap:2px;padding:12px 14px;color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:12px;transition:border-color .15s,transform .12s}
.console .next li a:hover{border-color:var(--accent);text-decoration:none}
.console .next li a:active{transform:scale(.99)}
main.console{width:min(960px,calc(100% - 24px));display:grid;grid-template-columns:minmax(0,1fr);gap:20px;margin-top:max(16px,3vh);padding:24px;align-content:start}
.console .who{display:flex;align-items:center;gap:14px;min-width:0}
.console .who .hero{width:48px;height:48px;flex:0 0 auto;margin:0}
.console .who .logo{width:auto;max-width:96px;max-height:48px;flex:0 0 auto;margin:0}
.console .legal,.console .by{grid-column:1/-1}
.console .who p{margin:0;min-width:0;line-height:1.3}
.console .who strong,.console .who span{display:block;overflow-wrap:anywhere}
.console .content{min-width:0}
.console h1{text-align:left;font-size:1.6rem;margin-bottom:12px}
.console h1+.sub,.console h1+.err{text-align:left}
.console h2{margin:28px 0 8px}
.console h3{margin:0 0 8px;font-size:1.02rem;font-weight:600;overflow-wrap:anywhere}
.console .panel{margin:0 0 12px;padding:16px;background:var(--card);border:1px solid var(--line);border-radius:16px}
.console .panel h2{margin:0 0 8px;font-size:1.1rem}
.console .panel>:last-child{margin-bottom:0}
.console .panel dl{margin:0}
.console .panel dl dt:first-child{margin-top:0}
.console .panel ul{margin-bottom:12px}
.console .confirm{border-color:var(--accent)}
.console form+form{margin-top:12px}
.console form~p.sub{text-align:left}
.console form>label:first-of-type{margin-top:0}
.console .panel button{margin-top:12px}
.console a.fed{margin-top:8px;text-align:center}
.console .meta{display:block;margin:0 0 8px;color:var(--muted);font-size:.85rem;line-height:1.55;overflow-wrap:anywhere}
.console .meta strong{color:var(--text)}
.console li.meta{margin:0;padding:8px 0}
.console li .meta{margin-bottom:0}
.console li form{margin-top:4px}
.console .ua{font-size:.75rem}
.console .badge{display:inline-block;padding:1px 9px;font-size:.72rem;font-weight:600;line-height:1.7;color:var(--ok);border:1px solid currentColor;border-radius:999px;vertical-align:middle;white-space:nowrap}
.console .badge.off{color:var(--muted)}
.console .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px}
.console .stat{display:block;padding:14px 16px;color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:16px}
.console .stat:hover{border-color:var(--accent);text-decoration:none}
.console .stat strong{display:block;font-size:1.6rem;line-height:1.2}
.console .stat span{color:var(--muted);font-size:.85rem}
.console .events li strong{display:block;font-size:.92rem}
.console .events li .meta{margin:0}
.console .events strong.err{margin:0}
@media (min-width:760px){main.console{padding:32px}}
@media (max-width:480px){main.console{padding:20px 14px;gap:16px}}
@media (forced-colors:active){.console .panel,.console .stat{border-color:CanvasText}.topnav a[aria-current=page]{text-decoration:underline;forced-color-adjust:none;color:Highlight}.topnav::before{background:Canvas;border-color:CanvasText}}
.topnav{position:sticky;top:0;z-index:50;height:44px}
.topnav::before{content:"";position:absolute;inset:0;z-index:-1;background:rgba(255,255,255,.8);border-bottom:1px solid rgba(0,0,0,.14);-webkit-backdrop-filter:saturate(180%) blur(20px);backdrop-filter:saturate(180%) blur(20px)}
@media (prefers-color-scheme:dark){.topnav::before{background:rgba(29,29,31,.72);border-bottom-color:rgba(255,255,255,.16)}}
.topnav .bar{display:flex;align-items:center;gap:8px;height:44px;max-width:1024px;margin:0 auto;padding:0 22px}
.topnav .brand{display:flex;align-items:center;justify-content:center;flex:0 0 auto;width:28px;height:28px;margin-left:-4px;color:var(--accent);border-radius:8px}
.topnav .mark{display:block;width:18px;height:18px}
.topnav .links{flex:1;display:flex;justify-content:center;gap:2px;min-width:0}
.topnav a{color:var(--text);text-decoration:none}
.topnav .links a,.topnav .out{position:relative;display:flex;align-items:center;height:44px;padding:0 12px;font-size:12px;line-height:17px;letter-spacing:-.01em;white-space:nowrap;opacity:.88;transition:opacity .15s}
.topnav .links a:hover,.topnav .out:hover{opacity:1;text-decoration:none}
.topnav .links a[aria-current=page]{opacity:1;font-weight:600}
.topnav .links a[aria-current=page]::after{content:"";position:absolute;left:50%;bottom:5px;width:4px;height:4px;margin-left:-2px;border-radius:50%;background:var(--accent)}
.topnav a:focus-visible,.topnav .navtoggle:focus-visible~.bar .burger{outline:2px solid var(--accent);outline-offset:-2px;border-radius:8px}
.topnav .out.mob,.topnav .burger,.topnav .navtoggle{display:none}
@media (max-width:834px){
.topnav .out.desk{display:none}
.topnav .navtoggle{display:block;position:absolute;top:7px;right:14px;z-index:2;width:30px;height:30px;min-height:0;margin:0;padding:0;border:0;opacity:0;cursor:pointer}
.topnav .burger{position:relative;display:flex;align-items:center;justify-content:center;flex:0 0 auto;width:30px;height:30px;margin-left:auto;margin-right:-8px}
.topnav .burger::before,.topnav .burger::after{content:"";position:absolute;width:16px;height:1.5px;border-radius:1px;background:var(--text);transition:transform .2s}
.topnav .burger::before{transform:translateY(-3px)}
.topnav .burger::after{transform:translateY(3px)}
.topnav .navtoggle:checked~.bar .burger::before{transform:rotate(45deg)}
.topnav .navtoggle:checked~.bar .burger::after{transform:rotate(-45deg)}
.topnav .links{display:none;position:fixed;top:44px;left:0;right:0;bottom:0;flex-direction:column;justify-content:flex-start;gap:0;overflow-y:auto;padding:8px 22px 32px;background:rgba(255,255,255,.92);-webkit-backdrop-filter:saturate(180%) blur(30px);backdrop-filter:saturate(180%) blur(30px);animation:tnfade .2s ease-out}
.topnav .navtoggle:checked~.bar .links{display:flex}
.topnav .links a,.topnav .out.mob{display:flex;height:auto;padding:13px 0;font-size:22px;line-height:1.2;font-weight:600;border-bottom:1px solid var(--line);opacity:.88}
.topnav .out.mob{display:flex;color:var(--link)}
.topnav .links a[aria-current=page]{color:var(--link)}
.topnav .links a[aria-current=page]::after{display:none}
body:has(.navtoggle:checked){overflow:hidden}
}
@media (max-width:834px) and (prefers-color-scheme:dark){.topnav .links{background:rgba(29,29,31,.92)}}
@keyframes tnfade{from{opacity:0}to{opacity:1}}
@media (prefers-reduced-motion:reduce){.topnav .links{animation:none}.topnav .burger::before,.topnav .burger::after,.topnav .links a,.topnav .out{transition:none}}
`
