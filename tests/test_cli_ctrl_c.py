import subprocess
import unittest
from unittest.mock import MagicMock, patch

from bap import cli


def child(*waits):
    proc = MagicMock()
    proc.wait.side_effect = list(waits)
    return proc


class TestCtrlC(unittest.TestCase):
    def run_child(self, proc, platform):
        """The exit code bap ends with after the interrupt."""
        with patch.object(cli.subprocess, "Popen", return_value=proc), patch.object(cli.sys, "platform", platform):
            with self.assertRaises(SystemExit) as done:
                cli._call(["edge"])
        return done.exception.code

    def test_interrupted_logout_keeps_the_credentials(self):
        proc = child(KeyboardInterrupt, 0)
        with patch("sys.argv", ["bap", "logout"]), patch.object(cli, "find_bapedge", return_value="edge"), \
             patch.object(cli.os.path, "isfile", return_value=True), patch.object(cli.os.path, "exists", return_value=True), \
             patch.object(cli.os.path, "isdir", return_value=True), patch.object(cli.os, "remove") as remove, \
             patch.object(cli.shutil, "rmtree") as rmtree, patch.object(cli.subprocess, "Popen", return_value=proc):
            with self.assertRaises(SystemExit):
                cli.main()
        remove.assert_not_called()
        rmtree.assert_not_called()

    def test_child_is_asked_to_stop_and_waited_for(self):
        proc = child(KeyboardInterrupt, 0)
        self.assertEqual(self.run_child(proc, "linux"), 0)
        proc.terminate.assert_called_once_with()
        proc.kill.assert_not_called()

    def test_windows_does_not_terminate_because_that_kills(self):
        proc = child(KeyboardInterrupt, 0)
        self.assertEqual(self.run_child(proc, "win32"), 0)
        proc.terminate.assert_not_called()
        proc.kill.assert_not_called()

    def test_stuck_child_or_second_ctrl_c_is_killed(self):
        for again in (subprocess.TimeoutExpired("edge", 1), KeyboardInterrupt):
            proc = child(KeyboardInterrupt, again, 0)
            self.assertEqual(self.run_child(proc, "linux"), 130)
            proc.kill.assert_called_once_with()

    def test_ctrl_c_in_bap_itself_prints_no_traceback(self):
        with patch("sys.argv", ["bap", "install"]), patch.object(cli, "install_main", side_effect=KeyboardInterrupt):
            with self.assertRaises(SystemExit) as done:
                cli.main()
        self.assertEqual(done.exception.code, 130)


if __name__ == "__main__":
    unittest.main()
