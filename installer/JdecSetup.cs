using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace JdecInstaller
{
    internal sealed class InstallOptions
    {
        public string InstallDir;
        public bool CreateStartMenu = true;
        public bool CreateDesktop = true;
        public bool RegisterJar = true;
        public bool LaunchAfter = true;
        public bool Silent;
    }

    internal static class InstallerCore
    {
        public const string AppName = "jdec Workbench";
        private const string Publisher = "jdec Contributors";
        private const string AppUrl = "https://github.com/spiderf5/Jdec";
        private const string UninstallSubkey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\jdec";
        private const string ProgIdSubkey = @"Software\Classes\JdecWorkbench.jar";
        private const string JarOpenWithSubkey = @"Software\Classes\.jar\OpenWithProgids";

        public static string DefaultInstallDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs",
                "jdec");
        }

        public static string LoadLicenseText()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream s = asm.GetManifestResourceStream("jdec_license.txt"))
            {
                if (s == null) return "MIT License (see LICENSE in installation directory).";
                using (StreamReader sr = new StreamReader(s))
                {
                    return sr.ReadToEnd();
                }
            }
        }

        public static void PerformInstall(InstallOptions opts, Action<int, string> onProgress)
        {
            string targetDir = Path.GetFullPath(opts.InstallDir);
            Directory.CreateDirectory(targetDir);
            string targetPrefix = targetDir.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal)
                ? targetDir
                : targetDir + Path.DirectorySeparatorChar;

            long totalBytes = 0;
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream zipStream = asm.GetManifestResourceStream("jdec_payload.zip"))
            {
                if (zipStream == null)
                {
                    throw new InvalidOperationException("Embedded payload archive missing.");
                }
                using (ZipArchive archive = new ZipArchive(zipStream, ZipArchiveMode.Read))
                {
                    int totalEntries = Math.Max(archive.Entries.Count, 1);
                    int done = 0;
                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        done++;
                        string rel = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                        if (rel.StartsWith("Jdec" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                        {
                            rel = rel.Substring(5);
                        }
                        if (string.IsNullOrEmpty(rel) || rel.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal))
                        {
                            continue;
                        }
                        string destPath = Path.GetFullPath(Path.Combine(targetDir, rel));
                        if (!destPath.StartsWith(targetPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new InvalidDataException("Unsafe archive path: " + entry.FullName);
                        }
                        string parent = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parent))
                        {
                            Directory.CreateDirectory(parent);
                        }
                        entry.ExtractToFile(destPath, true);
                        totalBytes += entry.Length;
                        if (onProgress != null && (done % 10 == 0 || done == totalEntries))
                        {
                            int pct = Math.Min(90, (int)((done * 90L) / totalEntries));
                            onProgress(pct, "Extracting: " + rel);
                        }
                    }
                }
            }

            if (onProgress != null) onProgress(92, "Writing uninstaller...");
            string uninstallPath = Path.Combine(targetDir, "Uninstall.exe");
            using (Stream uninstStream = asm.GetManifestResourceStream("jdec_uninstall.exe"))
            {
                if (uninstStream == null)
                {
                    throw new InvalidOperationException("Embedded uninstaller binary missing.");
                }
                using (FileStream fs = File.Create(uninstallPath))
                {
                    uninstStream.CopyTo(fs);
                }
            }

            string exePath = Path.Combine(targetDir, "Jdec.exe");
            if (!File.Exists(exePath))
            {
                throw new FileNotFoundException("Extracted bundle does not contain Jdec.exe", exePath);
            }

            if (onProgress != null) onProgress(95, "Registering installation...");
            WriteUninstallRegistry(targetDir, exePath, uninstallPath, (int)Math.Max(1L, totalBytes / 1024L));

            if (opts.RegisterJar)
            {
                WriteJarAssociation(exePath);
            }

            if (onProgress != null) onProgress(98, "Creating shortcuts...");
            if (opts.CreateStartMenu)
            {
                string startFolder = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                    AppName);
                Directory.CreateDirectory(startFolder);
                CreateShortcut(Path.Combine(startFolder, AppName + ".lnk"), exePath, "jdec Bytecode Decompiler Workbench");
                CreateShortcut(Path.Combine(startFolder, "Uninstall " + AppName + ".lnk"), uninstallPath, "Uninstall " + AppName);
            }
            if (opts.CreateDesktop)
            {
                string desktopLink = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    AppName + ".lnk");
                CreateShortcut(desktopLink, exePath, "jdec Bytecode Decompiler Workbench");
            }

            if (onProgress != null) onProgress(100, "Installation complete.");
        }

        private static void WriteUninstallRegistry(string installDir, string exePath, string uninstallPath, int estimatedKb)
        {
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(UninstallSubkey))
            {
                key.SetValue("DisplayName", AppName);
                key.SetValue("DisplayVersion", BuildMeta.Version);
                key.SetValue("Publisher", Publisher);
                key.SetValue("URLInfoAbout", AppUrl);
                key.SetValue("InstallLocation", installDir);
                key.SetValue("DisplayIcon", exePath);
                key.SetValue("UninstallString", "\"" + uninstallPath + "\"");
                key.SetValue("QuietUninstallString", "\"" + uninstallPath + "\" --silent");
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                key.SetValue("EstimatedSize", estimatedKb, RegistryValueKind.DWord);
            }
        }

        private static void WriteJarAssociation(string exePath)
        {
            using (RegistryKey openWith = Registry.CurrentUser.CreateSubKey(JarOpenWithSubkey))
            {
                openWith.SetValue("JdecWorkbench.jar", "");
            }
            using (RegistryKey progId = Registry.CurrentUser.CreateSubKey(ProgIdSubkey))
            {
                progId.SetValue("", "Java Archive (" + AppName + ")");
                using (RegistryKey iconKey = progId.CreateSubKey("DefaultIcon"))
                {
                    iconKey.SetValue("", "\"" + exePath + "\",0");
                }
                using (RegistryKey cmdKey = progId.CreateSubKey(@"shell\open\command"))
                {
                    cmdKey.SetValue("", "\"" + exePath + "\" \"%1\"");
                }
            }
        }

        private static void CreateShortcut(string shortcutPath, string targetPath, string description)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            object shell = null;
            object lnk = null;
            try
            {
                shell = Activator.CreateInstance(shellType);
                lnk = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { shortcutPath });
                Type lnkType = lnk.GetType();
                lnkType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, lnk, new object[] { targetPath });
                lnkType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, lnk, new object[] { Path.GetDirectoryName(targetPath) ?? "" });
                lnkType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, lnk, new object[] { targetPath + ",0" });
                lnkType.InvokeMember("Description", BindingFlags.SetProperty, null, lnk, new object[] { description });
                lnkType.InvokeMember("Save", BindingFlags.InvokeMethod, null, lnk, null);
            }
            finally
            {
                if (lnk != null && Marshal.IsComObject(lnk)) Marshal.FinalReleaseComObject(lnk);
                if (shell != null && Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
            }
        }
    }

    internal sealed class SetupForm : Form
    {
        private readonly TextBox _dirBox = new TextBox();
        private readonly CheckBox _chkStart = new CheckBox();
        private readonly CheckBox _chkDesktop = new CheckBox();
        private readonly CheckBox _chkJar = new CheckBox();
        private readonly CheckBox _chkLaunch = new CheckBox();
        private readonly ProgressBar _progress = new ProgressBar();
        private readonly Label _status = new Label();
        private readonly Button _installBtn = new Button();
        private readonly Button _cancelBtn = new Button();
        private readonly Button _browseBtn = new Button();
        private bool _installing;

        public SetupForm(InstallOptions defaults)
        {
            Text = InstallerCore.AppName + " " + BuildMeta.Version + " Setup";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(540, 440);
            Font = new Font("Segoe UI", 9F);

            Label header = new Label
            {
                Text = "Install " + InstallerCore.AppName + " (" + BuildMeta.Version + ")",
                Font = new Font("Segoe UI Semibold", 13F),
                Location = new Point(20, 16),
                Size = new Size(500, 28)
            };
            Controls.Add(header);

            Label sub = new Label
            {
                Text = "Offline Java Bytecode Decompiler, Structural Analyzer & Verification Workbench",
                ForeColor = SystemColors.GrayText,
                Location = new Point(22, 46),
                Size = new Size(498, 20)
            };
            Controls.Add(sub);

            Label licLabel = new Label
            {
                Text = "License Agreement (MIT):",
                Location = new Point(20, 74),
                Size = new Size(200, 18)
            };
            Controls.Add(licLabel);

            TextBox licBox = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Location = new Point(20, 96),
                Size = new Size(500, 108),
                BackColor = Color.White,
                Text = InstallerCore.LoadLicenseText().Replace("\n", Environment.NewLine)
            };
            Controls.Add(licBox);

            Label dirLabel = new Label
            {
                Text = "Destination Folder:",
                Location = new Point(20, 214),
                Size = new Size(200, 18)
            };
            Controls.Add(dirLabel);

            _dirBox.Location = new Point(20, 236);
            _dirBox.Size = new Size(412, 24);
            _dirBox.Text = defaults.InstallDir;
            Controls.Add(_dirBox);

            _browseBtn.Text = "Browse...";
            _browseBtn.Location = new Point(440, 235);
            _browseBtn.Size = new Size(80, 26);
            _browseBtn.Click += delegate
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog())
                {
                    fbd.SelectedPath = _dirBox.Text;
                    if (fbd.ShowDialog(this) == DialogResult.OK)
                    {
                        _dirBox.Text = Path.Combine(fbd.SelectedPath, "jdec");
                    }
                }
            };
            Controls.Add(_browseBtn);

            _chkStart.Text = "Create Start Menu shortcuts";
            _chkStart.Checked = defaults.CreateStartMenu;
            _chkStart.Location = new Point(22, 270);
            _chkStart.Size = new Size(240, 22);
            Controls.Add(_chkStart);

            _chkDesktop.Text = "Create Desktop shortcut";
            _chkDesktop.Checked = defaults.CreateDesktop;
            _chkDesktop.Location = new Point(280, 270);
            _chkDesktop.Size = new Size(240, 22);
            Controls.Add(_chkDesktop);

            _chkJar.Text = "Register Open-With for .jar files";
            _chkJar.Checked = defaults.RegisterJar;
            _chkJar.Location = new Point(22, 296);
            _chkJar.Size = new Size(240, 22);
            Controls.Add(_chkJar);

            _chkLaunch.Text = "Launch jdec Workbench on finish";
            _chkLaunch.Checked = defaults.LaunchAfter;
            _chkLaunch.Location = new Point(280, 296);
            _chkLaunch.Size = new Size(240, 22);
            Controls.Add(_chkLaunch);

            _status.Text = "Ready to install.";
            _status.Location = new Point(20, 330);
            _status.Size = new Size(500, 20);
            Controls.Add(_status);

            _progress.Location = new Point(20, 354);
            _progress.Size = new Size(500, 22);
            _progress.Minimum = 0;
            _progress.Maximum = 100;
            Controls.Add(_progress);

            _installBtn.Text = "Install";
            _installBtn.Location = new Point(352, 392);
            _installBtn.Size = new Size(82, 30);
            _installBtn.Click += OnInstallClick;
            Controls.Add(_installBtn);

            _cancelBtn.Text = "Cancel";
            _cancelBtn.Location = new Point(440, 392);
            _cancelBtn.Size = new Size(80, 30);
            _cancelBtn.Click += delegate { if (!_installing) Close(); };
            Controls.Add(_cancelBtn);
        }

        private void OnInstallClick(object sender, EventArgs e)
        {
            if (_installing) return;
            string dir = _dirBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(dir))
            {
                MessageBox.Show(this, "Please select an installation directory.", InstallerCore.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _installing = true;
            _installBtn.Enabled = false;
            _browseBtn.Enabled = false;
            _cancelBtn.Enabled = false;
            _dirBox.Enabled = false;
            _chkStart.Enabled = false;
            _chkDesktop.Enabled = false;
            _chkJar.Enabled = false;
            _chkLaunch.Enabled = false;

            InstallOptions opts = new InstallOptions
            {
                InstallDir = dir,
                CreateStartMenu = _chkStart.Checked,
                CreateDesktop = _chkDesktop.Checked,
                RegisterJar = _chkJar.Checked,
                LaunchAfter = _chkLaunch.Checked
            };

            Thread worker = new Thread(delegate ()
            {
                try
                {
                    InstallerCore.PerformInstall(opts, delegate (int pct, string msg)
                    {
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _progress.Value = Math.Max(0, Math.Min(100, pct));
                            _status.Text = msg;
                        });
                    });
                    BeginInvoke((MethodInvoker)delegate
                    {
                        _installing = false;
                        if (opts.LaunchAfter)
                        {
                            Process.Start(new ProcessStartInfo(Path.Combine(opts.InstallDir, "Jdec.exe"))
                            {
                                WorkingDirectory = opts.InstallDir,
                                UseShellExecute = true
                            });
                        }
                        else
                        {
                            MessageBox.Show(this, InstallerCore.AppName + " was installed successfully.", InstallerCore.AppName + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        }
                        Close();
                    });
                }
                catch (Exception ex)
                {
                    BeginInvoke((MethodInvoker)delegate
                    {
                        _installing = false;
                        _installBtn.Enabled = true;
                        _browseBtn.Enabled = true;
                        _cancelBtn.Enabled = true;
                        _dirBox.Enabled = true;
                        _chkStart.Enabled = true;
                        _chkDesktop.Enabled = true;
                        _chkJar.Enabled = true;
                        _chkLaunch.Enabled = true;
                        MessageBox.Show(this, "Installation failed:\n" + ex.Message, InstallerCore.AppName + " Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    });
                }
            });
            worker.IsBackground = true;
            worker.Start();
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            InstallOptions opts = new InstallOptions
            {
                InstallDir = InstallerCore.DefaultInstallDir()
            };
            bool runUninstall = false;

            foreach (string raw in args)
            {
                if (string.Equals(raw, "--silent", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(raw, "/S", StringComparison.OrdinalIgnoreCase))
                {
                    opts.Silent = true;
                    opts.LaunchAfter = false;
                }
                else if (raw.StartsWith("--dir=", StringComparison.OrdinalIgnoreCase))
                {
                    opts.InstallDir = raw.Substring(6).Trim('"');
                }
                else if (string.Equals(raw, "--no-desktop", StringComparison.OrdinalIgnoreCase))
                {
                    opts.CreateDesktop = false;
                }
                else if (string.Equals(raw, "--no-startmenu", StringComparison.OrdinalIgnoreCase))
                {
                    opts.CreateStartMenu = false;
                }
                else if (string.Equals(raw, "--no-jar-assoc", StringComparison.OrdinalIgnoreCase))
                {
                    opts.RegisterJar = false;
                }
                else if (string.Equals(raw, "--no-launch", StringComparison.OrdinalIgnoreCase))
                {
                    opts.LaunchAfter = false;
                }
                else if (string.Equals(raw, "--uninstall", StringComparison.OrdinalIgnoreCase))
                {
                    runUninstall = true;
                }
            }

            if (runUninstall)
            {
                string uninst = Path.Combine(opts.InstallDir, "Uninstall.exe");
                if (File.Exists(uninst))
                {
                    string extra = opts.Silent ? " --silent" : "";
                    Process p = Process.Start(new ProcessStartInfo(uninst, "--dir=\"" + opts.InstallDir + "\"" + extra)
                    {
                        UseShellExecute = false
                    });
                    if (p != null)
                    {
                        p.WaitForExit();
                        return p.ExitCode;
                    }
                }
                return 1;
            }

            if (opts.Silent)
            {
                InstallerCore.PerformInstall(opts, null);
                return 0;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm(opts));
            return 0;
        }
    }
}
