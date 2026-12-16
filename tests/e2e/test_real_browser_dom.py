"""Run the production content script in real, isolated headless Chrome on local DOM.

This verifies browser DOM behavior, not live site selectors, extension install,
Native Messaging registration, or successful server delivery.
"""
import os
from pathlib import Path
import subprocess

import pytest


@pytest.mark.parametrize('switch_context', [False, True])
@pytest.mark.parametrize('rich_text', [False, True])
def test_chrome_content_script_handoff(tmp_path: Path, switch_context: bool, rich_text: bool) -> None:
    chrome = Path(os.environ.get('PROGRAMFILES', '')) / 'Google/Chrome/Application/chrome.exe'
    if not chrome.exists():
        pytest.skip('Chrome is not installed')
    extension = Path(__file__).resolve().parents[2] / 'extensions/browser-sidebar'
    i18n = (extension / 'i18n.js').read_text(encoding='utf-8')
    content = (extension / 'content.js').read_text(encoding='utf-8')
    # Only the Chrome messaging boundary is shimmed. DOM, events, location,
    # timers and the browser JavaScript engine are real.
    harness = '''
      let handler;
      window.chrome = {runtime: {onMessage: {addListener(fn) {handler = fn;}}}};
      window.clickCount = 0;
      document.querySelector('#current').addEventListener('input', () => {
        document.body.dataset.editorInput = 'observed';
      });
    '''
    run = '''
      handler({type: 'MINIGUARD_INJECT_REDACTED', text: 'SYNTHETIC_REDACTED',
        expectedOrigin: location.origin, expectedConversationId: location.pathname}, {}, result => {
        const out = document.createElement('pre'); out.id = 'result';
        const editor = document.querySelector('#current');
        out.textContent = JSON.stringify({text: editor.isContentEditable ? editor.textContent : editor.value,
          clicks: window.clickCount, sendTriggered: !!result.sendTriggered,
          delivered: !!result.delivered}); document.body.appendChild(out);
      });
    '''
    if switch_context:
        # A local file cannot navigate history to a different path; inject a
        # mismatching expected path instead to verify fail-closed before write.
        run = run.replace('expectedConversationId: location.pathname', "expectedConversationId: '/different'")
    page = tmp_path / 'fixture.html'
    editor = ('<div id="current" class="ProseMirror" contenteditable="true"></div>' if rich_text
              else '<textarea id="current" placeholder="Prompt"></textarea>')
    page.write_text('<!doctype html><meta charset="utf-8">'
                    '<form hidden><textarea id="prompt-textarea"></textarea>'
                    '<button type="button" data-testid="send-button" onclick="window.clickCount+=100">Old</button></form>'
                    '<button type="button" data-testid="send-button" onclick="window.clickCount+=10">Unrelated</button>'
                    '<form>' + editor +
                    '<button type="button" data-testid="send-button" onclick="window.clickCount++">Send</button></form>'
                    '<script>' + harness + i18n + content + run + '</script>', encoding='utf-8')
    result = subprocess.run([str(chrome), '--headless=new', '--no-first-run', '--disable-background-networking',
                             '--disable-extensions', '--disable-sync', '--no-default-browser-check',
                             '--user-data-dir=' + str(tmp_path / 'chrome-profile'),
                             '--virtual-time-budget=1500', '--dump-dom', page.as_uri()],
                            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30)
    assert result.returncode == 0, result.stderr
    assert 'id="result"' in result.stdout, result.stderr
    expected = '"clicks":0,"sendTriggered":false,"delivered":false' if switch_context else '"clicks":1,"sendTriggered":true,"delivered":false'
    assert expected in result.stdout
    if not switch_context:
        assert '"text":"SYNTHETIC_REDACTED"' in result.stdout
        assert 'data-editor-input="observed"' in result.stdout
