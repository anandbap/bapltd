package api

// pageStyle gives the small server-rendered pages the console look of /agents. It is inline because
// their content security policy allows no stylesheet to be loaded. The top bar is drawn by CSS, so
// that no page needs more markup for it.
const pageStyle = `
:root{--bg:#f6f5f1;--surface:#fff;--ink:#14181f;--ink-2:#4a5260;--ink-3:#6b7382;--line:#e4e2da;--ok:#1d7a55;--ok-bg:#e6f3ec;--bad:#b3261e;--accent:#1f4fd8}
*{box-sizing:border-box}
body{margin:0;padding:0 16px 32px;background:var(--bg);color:var(--ink);font:14px/1.45 "Segoe UI",system-ui,-apple-system,Arial,sans-serif}
body::before{content:"Agent Watch";display:block;margin:0 -16px 20px;padding:13px 16px;background:var(--ink);color:#fff;font-weight:700}
body>*{max-width:1100px;margin-left:auto;margin-right:auto}
h1{font-size:19px;margin-top:0;margin-bottom:8px}
a{color:var(--accent)}
code{font:12.5px ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
ul,form:not(.card form){background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:14px 16px 14px 32px}
form:not(.card form){padding-left:16px}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);margin-top:12px}
th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{background:#eeece5;font-size:12px;color:var(--ink-2)}
tbody tr:hover{background:#faf9f6}
.text{white-space:pre-wrap;overflow-wrap:anywhere}
button,.btn{display:inline-block;font:inherit;font-size:13px;font-weight:600;cursor:pointer;border-radius:7px;padding:6px 14px;margin-right:6px;border:1px solid #c9c6bb;background:var(--surface);color:var(--ink);text-decoration:none}
button.app,.btn-email{background:var(--ok);border-color:var(--ok);color:#fff}
button.den{border-color:var(--bad);color:var(--bad)}
input[type=text],input[type=email]{width:100%;font:inherit;padding:8px 10px;border-radius:7px;border:1px solid #c9c6bb}
input:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid var(--accent);outline-offset:1px}
.card{max-width:460px;margin-top:24px;background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:24px}
.card p{color:var(--ink-2)}
.card label{display:block;font-size:12px;font-weight:600;color:var(--ink-2);margin-bottom:6px}
.card .btn{display:flex;align-items:center;justify-content:center;gap:10px;width:100%;padding:10px 14px;margin:0 0 10px}
.btn-github{background:#24292f;border-color:#24292f;color:#fff}
.badge{display:inline-block;margin-bottom:12px;padding:3px 10px;border-radius:99px;background:var(--bg);font-size:11.5px;font-weight:700;color:var(--ink-2)}
input[type=text].code-box{margin-bottom:16px;font:700 22px ui-monospace,Consolas,monospace;letter-spacing:4px;text-align:center}
.footer{margin-top:18px;padding-top:12px;border-top:1px solid var(--line);font-size:12px;color:var(--ink-3);text-align:center}
.icon{width:48px;height:48px;margin:0 auto 14px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:24px;background:var(--ok-bg);color:var(--ok)}
.info-box{margin-bottom:16px;padding:12px;border:1px solid var(--line);border-radius:7px;background:var(--bg);font:13px ui-monospace,Consolas,monospace;word-break:break-all;text-align:left}
.terminal-tip{padding:10px;border-radius:7px;background:var(--ok-bg);color:var(--ok);font-weight:600}
`
