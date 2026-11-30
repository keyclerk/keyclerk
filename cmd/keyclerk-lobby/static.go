// SPDX-License-Identifier: EUPL-1.2

package main

import "net/http"

// lobbyCSS is the one stylesheet (decision 0036 point 41): palette B (brand/BRAND.md), light and dark, system fonts,
// 16 px inputs (no zoom on phones), 44 px touch targets, a visible focus ring, colour never the only signal.
const lobbyCSS = `:root{--paper:#f2f4f7;--surface:#fff;--ink:#17142b;--muted:#4a4f5c;--line:#6b7080;--accent:#c85d16;
--link:#9a4a12;--button:#17142b;--button-ink:#fff;--bad:#b0262f;
font-family:"IBM Plex Sans",system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",Arial,sans-serif}
@media (prefers-color-scheme:dark){:root{--paper:#0f1420;--surface:#182033;--ink:#fff;--muted:#b4bccb;--line:#8a93a6;
--accent:#f0954f;--link:#f0954f;--button:#f0954f;--button-ink:#17142b;--bad:#ff8a8a}}
*{box-sizing:border-box}
body{margin:0;background:#f2f4f7;background:var(--paper);color:#17142b;color:var(--ink);font-size:1rem;line-height:1.5}
a{color:var(--link)}
.skip{position:absolute;left:-999px}.skip:focus{left:16px;top:8px;background:var(--surface);padding:8px}
.bar,.foot,main{max-width:36rem;margin:0 auto;padding:16px}
.bar{position:relative;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;
border-bottom:2px solid var(--accent);overflow:hidden}
.rings{position:absolute;right:-30px;top:-44px;width:150px;height:75px;opacity:.16;pointer-events:none}
.bar{padding-top:26px}
.rings circle{fill:none;stroke-width:9}.ring-i{stroke:var(--ink)}.ring-a{stroke:var(--accent)}
.site{position:relative;display:flex;align-items:center;gap:10px;font-weight:600;font-size:1.0625rem;color:var(--ink);
text-decoration:none}
.logo{width:40px;height:40px;object-fit:contain;border-radius:8px}
.langs{position:relative}
.langs a,.langs span{margin-left:12px}.langs span{font-weight:600}
h1{font-size:1.75rem;line-height:1.2;margin:24px 0 16px}h2{font-size:1.25rem;margin:32px 0 8px}
@media (min-width:40em){h1{font-size:2rem}}
legend h1{margin-top:8px}fieldset{border:0;padding:0;margin:0 0 24px}
label{display:block;font-weight:600;margin:20px 0 4px}
label.row{display:flex;align-items:center;gap:12px;font-weight:400;min-height:44px;margin:4px 0;padding:8px 12px;
background:var(--surface);border:1px solid var(--line);border-radius:6px}
label.row input{width:22px;height:22px;margin:0;accent-color:var(--accent)}
.hint{color:var(--muted);margin:0 0 6px;font-size:.9375rem}
input:not([type=radio]):not([type=checkbox]),textarea{width:100%;font:inherit;font-size:1rem;padding:10px 12px;
color:var(--ink);background:var(--surface);border:2px solid var(--line);border-radius:6px}
input.code{font-family:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace;font-size:1.25rem;letter-spacing:.08em}
input[aria-invalid=true]{border-color:var(--bad)}
button{font:inherit;font-weight:600;min-height:44px;padding:10px 20px;margin-top:24px;cursor:pointer;
color:var(--button-ink);background:var(--button);border:2px solid var(--button);border-radius:6px}
button.secondary{color:var(--ink);background:transparent;border-color:var(--line)}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
h1.lead{font-size:2.25rem;letter-spacing:-.015em;margin-bottom:24px}
.choices{list-style:none;padding:0;margin:0}
.tags li,label.tag{position:relative;margin:12px 0;padding:14px 16px 14px 46px;background:var(--surface);
border:1px solid var(--line);border-radius:6px 14px 14px 6px}
label.tag::before{content:"";position:absolute;left:16px;top:50%;width:12px;height:12px;margin-top:-6px;
border-radius:50%;background:var(--paper);border:2px solid var(--accent)}
.tags li::before{content:"";position:absolute;left:18px;top:50%;width:10px;height:10px;margin-top:-5px;border-radius:50%;
background:var(--paper);box-shadow:inset 0 1px 2px rgba(0,0,0,.35);border:1px solid var(--line)}
.tags li::after{content:"";position:absolute;left:-1px;top:50%;width:20px;height:2px;margin-top:-1px;background:var(--accent)}
.tags li:hover,.tags li:focus-within{border-color:var(--accent)}
.tags a{font-weight:600;font-size:1.125rem;text-decoration:none;color:var(--ink)}
.tags a::after{content:"";position:absolute;inset:0}
.tags span{display:block;color:var(--muted);margin-top:2px}
label.tag{padding-left:46px}label.tag input{position:absolute;opacity:0;width:1px;height:1px}
label.tag:has(input:checked){border-color:var(--accent);box-shadow:inset 4px 0 0 var(--accent)}
label.tag:has(input:checked)::before{background:var(--accent)}
label.tag:has(input:focus-visible){outline:3px solid var(--accent);outline-offset:2px}
.progress{margin:20px 0 8px}.step-now{margin:0 0 6px;font-weight:600}.step-next{margin:6px 0 0;color:var(--muted);font-size:.9375rem}
.steps{display:flex;gap:6px;list-style:none;padding:0;margin:0;counter-reset:s;font-size:.875rem}
.steps li{flex:1;counter-increment:s;padding-top:8px;border-top:4px solid var(--line);color:var(--muted)}
.steps li::before{content:counter(s) " ";font-weight:600}
.steps li.past{border-top-color:var(--ink);color:var(--ink)}
.steps li[aria-current]{border-top-color:var(--accent);color:var(--ink);font-weight:600}
.ticket{position:relative;margin:16px 0 24px;padding:20px 20px 16px 48px;background:var(--surface);
border:2px dashed var(--line);border-radius:10px}
.ticket::before{content:"";position:absolute;left:18px;top:24px;width:12px;height:12px;border-radius:50%;
background:var(--paper);box-shadow:inset 0 1px 2px rgba(0,0,0,.35);border:1px solid var(--line)}
.ticket::after{content:"";position:absolute;left:-2px;top:29px;width:22px;height:2px;background:var(--accent)}
.ticket-label{margin:0;color:var(--muted);font-size:.9375rem}.entry{display:flex;flex-wrap:wrap;align-items:center;gap:2px 10px}.entry .org{flex-basis:100%;color:var(--muted);font-size:.875rem}
.entry-logo{width:28px;height:28px;object-fit:contain;border-radius:6px}
.timeline{list-style:none;margin:16px 0;padding:0 0 0 22px;border-left:2px solid var(--line)}
.timeline li{position:relative;margin:0 0 14px;padding-left:14px}
.timeline li::before{content:"";position:absolute;left:-30px;top:4px;width:12px;height:12px;border-radius:50%;
background:var(--paper);border:2px solid var(--line)}
.timeline li.done::before{background:var(--ink);border-color:var(--ink)}
.timeline li.now::before{background:var(--accent);border-color:var(--accent)}
.timeline li.late::before,.timeline li.bad::before{background:var(--bad);border-color:var(--bad)}
.timeline .when{display:block;color:var(--muted);font-size:.875rem}.timeline .what{display:block}
.timeline li.late .what,.timeline li.bad .what{color:var(--bad);font-weight:600}
.follow-what{font-weight:600;margin:8px 0 0}
.late-box{border-left:4px solid var(--bad);background:var(--surface);padding:4px 16px 12px;margin:16px 0}
label.check{font-weight:400}label.check input{width:22px;height:22px;accent-color:var(--accent)}
.ref-inline{font-family:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace;color:var(--ink)}
.ref-for{margin:0 0 10px;color:var(--muted);font-size:.875rem}
.error{border-left:4px solid var(--bad);padding:4px 16px;margin:16px 0;background:var(--surface)}
.error h2{font-size:1.0625rem;margin:10px 0 4px;color:var(--bad)}
.error p{color:var(--bad);font-weight:600}.error a{color:var(--bad)}
.opt{font-weight:400;color:var(--muted)}
.summary{font-size:1.125rem;font-weight:600;margin:12px 0 4px;padding:12px 16px;background:var(--surface);
border-left:4px solid var(--accent);border-radius:4px}
.for{color:var(--muted)}.note{border-left:4px solid var(--accent);padding-left:12px}
details{margin:20px 0}summary{cursor:pointer;color:var(--link);min-height:44px;line-height:44px}
.panel{border:2px solid var(--ink);border-radius:8px;padding:16px 20px;margin:24px 0;background:var(--surface)}
.panel h1{margin-top:0}
.ref{font-family:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace;font-size:1.5rem;letter-spacing:.05em;
margin:4px 0;user-select:all}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;background:var(--surface);padding:16px;
border:1px solid var(--line);border-radius:6px}.facts dt{font-weight:600}.facts dd{margin:0;overflow-wrap:anywhere}
.foot{display:flex;gap:16px;justify-content:space-between;color:var(--muted);font-size:.875rem;
border-top:1px solid var(--line);margin-top:48px}
@media (forced-colors:active){label.tag input{position:static;opacity:1;width:20px;height:20px}
label.tag::before,.tags li::before,.tags li::after,.ticket::before,.ticket::after{display:none}
.tags li,label.tag,.ticket{padding-left:16px}.timeline li::before{forced-color-adjust:none;background:CanvasText;
border-color:CanvasText}.rings{display:none}:focus-visible{outline:3px solid Highlight}}
@media print{.bar,.foot,form,details,.skip{display:none}body{background:#fff;color:#000}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
`

func cssHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write([]byte(lobbyCSS))
}
