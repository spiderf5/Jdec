using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;

namespace JdecInstaller
{
    internal static class Program
    {
        private const string AppName = "jdec Workbench";
        private const string UninstallSubkey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\jdec";
        private const string ProgIdSubkey = @"Software\Classes\JdecWorkbench.jar";
        private const string JarOpenWithSubkey = @"Software\Classes\.jar\OpenWithProgids";

        [STAThread]
        private static int Main(string[] args)
        {
            bool silent = false;
            string customDir = null;
            foreach (string raw in args)
            {
                if (string.Equals(raw, "--silent", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(raw, "/S", StringComparison.OrdinalIgnoreCase))
                {
                    silent = true;
                }
                else if (raw.StartsWith("--dir=", StringComparison.OrdinalIgnoreCase))
                {
                    customDir = raw.Substring(6).Trim('"');
                }
            }

            string installDir = string.IsNullOrWhiteSpace(customDir)
                ? AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                : Path.GetFullPath(customDir);

            if (!silent)
            {
                Application.EnableVisualStyles();
                DialogResult ans = MessageBox.Show(
                    "Remove " + AppName + " from:\n" + installDir + "\n\nInstalled shortcuts and .jar Open-With entries will also be removed.",
                    "Uninstall " + AppName,
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question);
                if (ans != DialogResult.Yes)
                {
                    return 0;
                }
            }

            RemoveShortcuts();
            RemoveRegistry();
            CleanupFiles(installDir);

            if (!silent)
            {
                MessageBox.Show(
                    AppName + " has been uninstalled.",
                    "Uninstall " + AppName,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            return 0;
        }

        private static void RemoveShortcuts()
        {
            try
            {
                string startFolder = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                    AppName);
                if (Directory.Exists(startFolder))
                {
                    Directory.Delete(startFolder, true);
                }
            }
            catch (Exception) { }

            try
            {
                string desktopLink = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    AppName + ".lnk");
                if (File.Exists(desktopLink))
                {
                    File.Delete(desktopLink);
                }
            }
            catch (Exception) { }
        }

        private static void RemoveRegistry()
        {
            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(UninstallSubkey, false);
            }
            catch (Exception) { }

            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(ProgIdSubkey, false);
            }
            catch (Exception) { }

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(JarOpenWithSubkey, true))
                {
                    if (key != null)
                    {
                        key.DeleteValue("JdecWorkbench.jar", false);
                    }
                }
            }
            catch (Exception) { }
        }

        private static void CleanupFiles(string installDir)
        {
            if (string.IsNullOrWhiteSpace(installDir) || !Directory.Exists(installDir))
            {
                return;
            }
            try
            {
                Environment.CurrentDirectory = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            }
            catch (Exception) { }

            string selfPath = Process.GetCurrentProcess().MainModule.FileName;
            foreach (string entry in Directory.GetDirectories(installDir))
            {
                try { Directory.Delete(entry, true); } catch (Exception) { }
            }
            foreach (string file in Directory.GetFiles(installDir))
            {
                if (string.Equals(Path.GetFullPath(file), Path.GetFullPath(selfPath), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                try { File.Delete(file); } catch (Exception) { }
            }

            try
            {
                string safeDir = installDir.Replace("\"", "");
                string cmd = "/c ping -n 2 127.0.0.1 >nul & rmdir /s /q \"" + safeDir + "\"";
                ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", cmd);
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                Process.Start(psi);
            }
            catch (Exception) { }
        }
    }
}
