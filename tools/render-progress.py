#!/usr/bin/env python3
"""Render a local, self-contained Chinese work ledger from verified state only."""
import argparse
from datetime import datetime
import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATUS = {'done': ('已验证', 'done'), 'current': ('正在做', 'current'),
          'todo': ('待执行', 'todo'), 'blocked': ('待适配', 'blocked'), 'failed': ('需整改', 'failed')}
CSS = '''
:root{color-scheme:light dark;--bg:#f5f7fb;--panel:#fff;--text:#182132;--muted:#69768b;--line:#e2e7f0;--brand:#265dd7;--soft:#eef3ff;--ok:#19734b;--warn:#a66816;--warnbg:#fff6e6;--danger:#b44448;--dangerbg:#fff0f1}
@media(prefers-color-scheme:dark){:root{--bg:#111720;--panel:#1a2330;--text:#e4ebf7;--muted:#a5b1c4;--line:#344052;--brand:#90b2ff;--soft:#233657;--ok:#83cfaa;--warn:#f0c17e;--warnbg:#3b301e;--danger:#f2a5a8;--dangerbg:#40272f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.7 "Microsoft YaHei",system-ui,sans-serif}main{max-width:1220px;margin:auto;padding:36px 28px 56px}header{display:flex;align-items:flex-start;justify-content:space-between;gap:22px}.eyebrow{font-size:11px;letter-spacing:2px;color:var(--brand);font-weight:700}h1{margin:4px 0 7px;font-size:30px;line-height:1.3;letter-spacing:-.7px}.subtitle,.muted{color:var(--muted)}.links{display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end}.button{display:inline-block;border:1px solid var(--line);background:var(--panel);border-radius:8px;padding:7px 12px;text-decoration:none;color:var(--brand);font-size:12px}button{font:inherit;cursor:pointer}.bar{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:15px 18px;display:flex;justify-content:space-between;gap:18px;margin:24px 0 16px}.current-label{font-size:11px;color:var(--muted);margin-bottom:2px}.bar strong{font-size:16px}.snapshot{font-size:11px;min-width:200px;text-align:right;color:var(--muted)}.requirements{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:22px}.metric{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px}.metric-label{font-size:12px;color:var(--muted)}.metric-value{font-size:23px;font-weight:700;line-height:1.5}.metric small{color:var(--muted)}.layout{display:grid;grid-template-columns:minmax(0,1fr) 335px;gap:18px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px}h2{margin:0 0 15px;font-size:16px}.item{position:relative;padding:0 0 22px 31px;border-left:1px solid var(--line);margin-left:8px}.item:last-child{padding-bottom:0;border:0}.dot{position:absolute;width:15px;height:15px;left:-8px;top:4px;border-radius:50%;border:2px solid var(--line);background:var(--panel)}.done .dot{border-color:var(--ok);background:var(--ok)}.current .dot{border-color:var(--brand);box-shadow:0 0 0 4px var(--soft)}.failed .dot{border-color:var(--danger)}.item-head{display:flex;align-items:center;justify-content:space-between;gap:10px}.item-title{font-weight:650;font-size:14px}.badge{font-size:10px;padding:2px 8px;border-radius:20px;color:var(--muted);background:var(--bg);white-space:nowrap}.badge.done{color:var(--ok);background:var(--bg)}.badge.current{color:var(--brand);background:var(--soft)}.badge.blocked,.badge.failed{color:var(--warn);background:var(--warnbg)}.item p{margin:5px 0 0;font-size:12px;color:var(--muted)}.evidence{font-family:Consolas,monospace;font-size:11px!important;overflow-wrap:anywhere}a{color:var(--brand)}aside>.panel+ .panel{margin-top:16px}.callout{padding:12px;border-radius:8px;background:var(--warnbg);color:var(--warn);font-size:12px}.rows{margin:0}.row{display:flex;gap:12px;padding:9px 0;border-bottom:1px solid var(--line);font-size:12px}.row:last-child{border:0}.row dt{color:var(--muted);flex:0 0 84px}.row dd{margin:0;overflow-wrap:anywhere}.note{font-size:12px;color:var(--muted);padding-left:17px;margin:0}.note li{margin:7px 0}.activity{margin-top:18px}.log{display:grid;grid-template-columns:110px 1fr;gap:12px;font-size:12px;padding:9px 0;border-bottom:1px solid var(--line)}.log:last-child{border:0}.log time{color:var(--muted)}footer{margin-top:18px;color:var(--muted);font-size:11px}code{font-family:Consolas,monospace;font-size:11px;overflow-wrap:anywhere}@media(max-width:900px){.layout{grid-template-columns:1fr}.requirements{grid-template-columns:1fr}header{display:block}.links{justify-content:flex-start;margin-top:14px}.bar{display:block}.snapshot{text-align:left;margin-top:8px}main{padding:22px 16px}h1{font-size:25px}}@media print{body{background:var(--panel)}.button{display:none}main{padding:0}.layout{grid-template-columns:1fr}.panel,.metric{break-inside:avoid}}
'''


def esc(value):
    return html.escape(str(value), quote=True)


def link(url, text):
    if not str(url).startswith(('https://', 'file:///')):
        raise ValueError('Unexpected link scheme')
    return '<a href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(text) + '</a>'


def render(state):
    tasks = []
    for task in state['phases']:
        label, style = STATUS[task['status']]
        evidence = esc(task.get('evidence', ''))
        if task.get('url'):
            evidence = link(task['url'], task.get('evidence', '查看证据'))
        tasks.append('<section class="item ' + style + '"><i class="dot" aria-hidden="true"></i><div class="item-head"><span class="item-title">'
                     + esc(task['name']) + '</span><span class="badge ' + style + '">' + label + '</span></div><p>'
                     + esc(task['description']) + '</p><p class="evidence">' + evidence + '</p></section>')
    rows = ''.join('<div class="row"><dt>' + esc(k) + '</dt><dd>' + esc(v) + '</dd></div>' for k, v in state['identity'].items())
    logs = ''.join('<div class="log"><time>' + esc(row['time']) + '</time><div>' + esc(row['text']) + '</div></div>' for row in reversed(state['activity']))
    notes = ''.join('<li>' + esc(note) + '</li>' for note in state['notes'])
    repository = state['repository']
    handoff = ''
    if state.get('project_handoff'):
        data = state['project_handoff']
        metadata = ''.join('<div class="row"><dt>' + esc(k) + '</dt><dd style="overflow-wrap:anywhere">'
                           + esc(v) + '</dd></div>' for k, v in data['details'].items())
        next_steps = ''.join('<li>' + esc(item) + '</li>' for item in data['next_steps'])
        handoff += ('<section class="panel activity" id="project-handoff"><h2>下个账号接手 · 先读这里</h2>'
                    + '<div class="callout">' + esc(data['goal']) + '</div><dl class="rows">'
                    + metadata + '</dl><h3>接手后的执行顺序</h3><ol>' + next_steps + '</ol></section>')
    if state.get('ssh_handoff'):
        data = state['ssh_handoff']
        metadata = ''.join('<div class="row"><dt>' + esc(k) + '</dt><dd>' + esc(v) + '</dd></div>'
                           for k, v in data['details'].items())
        commands = ''.join('<p><strong>' + esc(item['label']) + '</strong></p><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'
                           + esc(item['command']) + '</pre>' for item in data['commands'])
        handoff += ('<section class="panel activity" id="ssh-handoff"><h2>换账号接续 · 原 SSH 连接</h2>'
                   + '<div class="callout">' + esc(data['notice']) + '</div><dl class="rows">'
                   + metadata + '</dl>' + commands + '</section>')
    return '''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="45"><title>NIO iOS16.5 · 施工进度看板</title><style>''' + CSS + '''</style></head><body><main><header><div><div class="eyebrow">NIO / PHONE IOS / EVIDENCE FIRST</div><h1>iOS 16.5 移植施工看板</h1><div class="subtitle">Motorola Edge S · SM8250 · 新仓库独立施工，不混用 iPadOS 结果</div></div><div class="links">''' + '<a class="button" href="' + esc(repository) + '" target="_blank" rel="noopener">源码仓库</a><a class="button" href="' + esc(repository + '/actions') + '" target="_blank" rel="noopener">CI 构建</a><button class="button" onclick="location.reload()">刷新快照</button></div></header><section class="bar"><div><div class="current-label">当前施工</div><strong>' + esc(state['headline']) + '</strong></div><div class="snapshot">最后核验：' + esc(state['updated']) + '<br>页面每45秒刷新 · 状态由实际核验更新</div></section><section class="requirements"><article class="metric"><div class="metric-label">系统目标</div><div class="metric-value">iOS 16.5 <small>20F66</small></div><small>iPhone X 供体 · XNU8796.101.5 · arm64</small></article><article class="metric"><div class="metric-label">运存验收要求</div><div class="metric-value">全部可用 RAM</div><small>安卓实读约7.49GiB · XNU全映射待验</small></article><article class="metric"><div class="metric-label">永久存储验收要求</div><div class="metric-value">128 GB <small>ROM</small></div><small>安卓空间非优先 · 尚未变更分区</small></article></section><div class="layout"><section class="panel"><h2>施工步骤与证据</h2>' + ''.join(tasks) + '</section><aside><section class="panel"><h2>本轮身份</h2><dl class="rows">' + rows + '</dl></section><section class="panel"><h2>尚未交付的部分</h2><div class="callout">' + esc(state['blocker']) + '</div></section><section class="panel"><h2>验收纪律</h2><ul class="note">' + notes + '</ul></section></aside></div>' + handoff + '<section class="panel activity"><h2>最近施工记录</h2>' + logs + '</section><footer>这是施工状态快照，不是自动成功判定。旧892的锁屏、中文、实体触摸只作回退参考，不代表iOS16.5已经运行。参考施工图：' + link('file:///C:/Users/Administrator/Desktop/nio-%E9%87%8D%E5%BB%BA%E6%96%BD%E5%B7%A5%E5%9B%BE-%E5%AE%98%E6%96%B9%E5%AF%B9%E9%BD%90.md', '打开本地原施工图') + '</footer></main></body></html>'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=ROOT / 'progress/state.json')
    parser.add_argument('--html', type=Path, required=True)
    args = parser.parse_args()
    state = json.loads(args.state.read_text(encoding='utf-8'))
    if not args.html.parent.is_dir():
        raise ValueError('Output parent directory must exist')
    if args.html.exists() and 'NIO iOS16.5 · 施工进度看板' not in args.html.read_text(encoding='utf-8'):
        raise ValueError('Refuse overwriting an unrelated existing file')
    page = render(state)
    args.html.write_text(page, encoding='utf-8')
    print(json.dumps({'html': str(args.html), 'updated': state['updated'], 'phase_count': len(state['phases'])}, ensure_ascii=False))


if __name__ == '__main__':
    main()
