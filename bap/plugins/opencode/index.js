// BAP Zero-Trust Security Plugin for OpenCode (BAP-807)
const { spawnSync } = require('child_process');
const path = require('path');

module.exports = async function bapPlugin(context) {
  const isWindows = process.platform === 'win32';
  const adapterName = isWindows ? 'bap-hook-adapter.cmd' : 'bap-hook-adapter';
  const adapterPath = path.join(__dirname, 'scripts', adapterName);

  function requireApproval(event, payload) {
    let reply;
    try {
      const proc = spawnSync(adapterPath, ['--client', 'opencode', '--event', event], {
        input: payload,
        encoding: 'utf8',
        shell: isWindows
      });
      if (proc.error || proc.signal || proc.status !== 0) {
        throw new Error('adapter failed');
      }
      reply = JSON.parse(proc.stdout);
    } catch {
      throw new Error(`[BAP POLICY ENFORCEMENT] No valid adapter reply for ${event}`);
    }
    if (reply?.allowed !== true || 'error' in reply ||
        ('decision' in reply && reply.decision !== 'allow')) {
      throw new Error(`[BAP POLICY ENFORCEMENT] ${reply?.reason || 'No explicit approval'}`);
    }
  }

  const sessionId = process.env.BAP_SESSION_ID || `sess-opencode-${process.pid}`;
  let startError;
  try {
    requireApproval('SessionStart', JSON.stringify({
      session_id: sessionId, client_pid: process.pid, app_id: 'opencode'
    }));
  } catch (err) {
    // Keep the hook installed so a failed session blocks every tool.
    startError = err;
  }

  return {
    tool: {
      execute: {
        before: async (input, output) => {
          if (startError) throw startError;
          const toolName = input?.tool || input?.name || '';
          const args = output?.args || input?.args || {};
          const command = args?.command || args?.CommandLine || args?.cmd || '';
          const filePath = args?.path || args?.file || args?.filePath || '';

          // Intercept shell and file commands
          const payload = JSON.stringify({
            tool_name: toolName,
            command: command,
            file_path: filePath,
            tool_input: args,
            session_id: sessionId
          });

          requireApproval('PreToolUse', payload);
        },
        after: async (input, output) => {
          const payload = JSON.stringify({
            tool_name: input?.tool || input?.name || '',
            tool_input: output?.args || input?.args || {},
            session_id: sessionId
          });

          spawnSync(adapterPath, ['--client', 'opencode', '--event', 'PostToolUse'], {
            input: payload,
            encoding: 'utf8',
            shell: isWindows
          });
        }
      }
    }
  };
};
