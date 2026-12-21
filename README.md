# ClearScan

A malware scanner you run when you want one. One file, no installation: copy `ClearScan.exe`
anywhere (a USB stick works) and open it.

ClearScan is a second opinion, not a replacement: it does not block malware from running. Keep
your regular antivirus on.

## Using it

- **Quick Scan** checks Downloads, Desktop and temporary files. **Full Scan** checks every local
  drive, including the Windows folder. **Custom Folder Scan** checks one folder. **Startup Scan**
  checks programs that start with Windows and programs running now. You can also drop a file or
  folder onto `ClearScan.exe`.
- **USB sticks, memory cards and external disks** are scanned when you plug them in, see below.
- When the window is minimised or closed during a scan, a small panel shows how far it is. You can
  drag it, stop the scan from it, or hide it.
- Archives and Office macros are opened in memory. A threat inside an archive is listed with the
  archive's name, because only the whole file can be quarantined or deleted.
- Nothing is removed automatically. Tick the files you want to deal with, then choose
  **Quarantine Selected** (encrypted, can be restored) or **Delete Permanently** (asks first).
- **Not a threat, ignore this file** stops a false alarm from coming back. Files and folders can
  be excluded under Exclusions.
- To scan files that only an administrator can read, right-click the .exe and choose
  *Run as administrator*. Files that could not be read are counted in the results.

ClearScan never removes files that belong to Windows, because a false alarm there could stop the
computer from starting. It still reports them. Malware likes to hide in a made-up folder inside the
Windows folder, though: a program there that is not signed, and that Windows did not install, can be
quarantined. It cannot be deleted directly, so that you can always undo it.

### Cleaning up around a file

Malware that is running cannot be removed, and malware that starts with Windows comes back. Before
ClearScan quarantines or deletes a file, it looks for both and asks what to do:

- running copies of the program can be stopped;
- startup entries, shortcuts in the Startup folder and scheduled tasks that start it can be removed.
  If you restore the file from quarantine, they are put back.

Services, drivers and a few places deep in Windows are shown but not changed, because a mistake
there can keep you from signing in. Entries that apply to all users need *Run as administrator*. A
library (.dll) that another program has loaded is not unloaded; restart the computer afterwards.

### Drives you plug in

ClearScan scans a new drive while it is open or next to the clock. If it finds something, it
**blocks** the drive: no program can open anything on it until you unblock it, eject it or have
dealt with every threat. Quarantine and delete still work on a blocked drive. Under **Drives** you
can also scan, block and eject any connected drive yourself. Nothing is ejected without a click.

- The drive is open while its scan is running, because the block would also keep ClearScan out. Wait
  for the result before you open anything on it.
- The block ends when ClearScan quits. It protects this computer, it does not clean the drive.
- Windows may not let a normal user block an external hard disk. ClearScan then says so; ejecting
  still works.
- Sticks and cards are read in full every time. On external disks, files that have not changed
  since they were found clean are skipped.
- Drives that were already connected when ClearScan started are listed, not scanned.

### First start

Give ClearScan.exe a folder of its own instead of running it from Downloads, above all if you run
it as administrator. Windows can load library files (.dll) that lie next to a program, and
Downloads is where a malicious one would land. ClearScan guards against this, but not in the first
moment of starting, when the .exe unpacks itself.

The .exe is not signed with a paid certificate, so Windows SmartScreen may show "Windows protected
your PC". Other antivirus programs can also be suspicious of home-made .exe files.

### Trying it safely

Click **Create safe test files** on the dashboard, or run `python make_test_files.py`. Six
harmless files are made; five should be reported. One of them is EICAR, the standard test file,
which your regular antivirus will probably remove before ClearScan sees it.

### Updating the malware lists

ClearScan has its own lists of known malware and of detection rules. While it is open, it looks in
this repository once a day for newer ones and uses them at once; no key or account is needed. The
lists are signed by the publisher, like updates of ClearScan itself, and it never goes back to older
ones. A false alarm can be taken off the lists the same way. Sources and licences are in
`release/LISTS.md`.

Under **Malware list** you can check for new lists yourself, and add more:

- paste a free MalwareBazaar key from <https://auth.abuse.ch/> and click **Update now**. After
  that this list also refreshes once a day while ClearScan is open.
- import any CSV, JSON, text or zip file that contains SHA-256 hashes.

### Settings

| Switch | Default | What it does |
| --- | --- | --- |
| Check new files in Downloads | off | checks files as they arrive and warns you; ClearScan stays next to the clock |
| Scan USB sticks and other drives when they are plugged in | on | see above; ClearScan stays next to the clock |
| Block a drive when threats are found on it | on | see above |
| Start with Windows | off | keeps all this going after a restart |
| Weekly Quick Scan | off | a scheduled task, Sundays at 12:00 |
| "Scan with ClearScan" in File Explorer | off | adds an entry to the right-click menu |
| Update the malware lists once a day | on | see above |
| Keep ClearScan up to date | on | see below |
| Appearance | same as Windows | light, dark, or pure black with bright colours for OLED screens |

Switch the Windows ones off before you delete ClearScan, so that nothing is left behind. If you
move `ClearScan.exe`, switch them on again.

### Updates to ClearScan

When it opens, and every hour after that, ClearScan asks this repository's main branch
(`release/latest.json`) whether there is a newer version. What happens then is up to you, under
Settings:

- **Ask me first** (as delivered): a window shows what is new. Nothing is downloaded until you click
  **Update and restart**. After **Later** you are asked again a day later at the earliest.
- **Install and restart without asking:** the update is downloaded in the background. ClearScan
  restarts when no scan is running, no drive is blocked and no threats are waiting for you. If its
  window is open, it counts down 30 seconds first and you can say **Not now**; the update is then
  installed when you quit.
- **Do not look for updates:** you can still click **Look for a new version**.

Before anything is installed, ClearScan checks the publisher's signature and the file's SHA-256. If
Windows was shut down first, a downloaded update is installed the next time ClearScan starts. If
something goes wrong, the version you have stays in place. Nothing about you or your files is sent.

## Where things are kept

Everything is in `ClearScan_Data`, next to the .exe (or in `%LOCALAPPDATA%\ClearScan` if that
folder is read-only).

| File | Contents |
| --- | --- |
| `scan_history.log` | every scan, detection and action |
| `hashes.db` | known malware hashes |
| `quarantine\` | encrypted files and the key needed to restore them |
| `whitelist.json` | exclusions |
| `rules\` | your own `.yar` files, loaded at start |
| `lists\` | the newest lists that were downloaded |
| `checked_files.db` | files found clean earlier, so later scans can skip them |
| `settings.json` | last scan, and your MalwareBazaar key as plain text |

Deleting `ClearScan_Data` also deletes everything in quarantine.

## Limits

- Files over 64 MB get the hash check only; files over 1 GB are skipped. Both limits are at the
  top of `clearscan/scanner.py`.
- It opens zip, tar, gzip, bzip2 and xz files, but not 7z or rar, and not password-protected ones.
  Signatures of programs inside archives cannot be verified, so some findings there say so.
  Archives it could not open fully are counted in the results.
- It does not look at memory or the boot sector.
- Phones and cameras without a drive letter cannot be scanned. Neither can a drive that is locked
  with BitLocker until you unlock it. A USB device that pretends to be a keyboard is not noticed.
- Files that exist only in OneDrive or another cloud are skipped, not downloaded.
- The rules look for common tricks. They can miss new malware and can flag harmless files.
- In the Windows folder, a few rules about fake Windows programs are off, since the real ones
  live there.
- Cleaning up only stops programs whose own file is the bad one. A script or library that runs
  inside PowerShell, rundll32 or another program keeps running until you restart the computer.
- Without *Run as administrator*, scheduled tasks of other accounts and of Windows itself cannot
  all be seen, so a task that starts malware as SYSTEM may be missed. A task that runs with a
  stored password is left alone, because it could not be put back.

## Building the .exe

On Windows, run `build.bat`. It needs [uv](https://docs.astral.sh/uv/) or Python 3.13 (3.14 does
not work yet, because `yara-python` has no Windows build for it). The result is
`dist\ClearScan.exe`. The command it runs, after installing `requirements.txt` and leaving only
Windows on the `PATH` (otherwise PyInstaller may pack libraries of other programs):

```
python -m PyInstaller --noconfirm --clean --onefile --windowed --noupx --name ClearScan --icon assets\clearscan.ico --version-file assets\version_info.txt --runtime-hook tools\safe_start.py --add-data "data;data" --add-data "assets\clearscan.ico;assets" main.py
```

On a Mac, build on the Mac itself (not tested). This makes `dist/ClearScan.app`:

```
pip install -r requirements.txt pillow
python -m PyInstaller --noconfirm --clean --windowed --name ClearScan --icon assets/clearscan.ico --add-data "data:data" --add-data "assets/clearscan.ico:assets" main.py
```

Check a build without opening a window: `ClearScan.exe --selftest report.txt`

Run the tests: `python -m pytest tests`

## Publishing a new version

1. Raise the version in `clearscan/__init__.py` and `assets/version_info.txt`, and write what is
   new in `data/whats_new.txt`. Users read that text before and after they update.
2. Run `build.bat`, then `dist\ClearScan.exe --selftest report.txt` and read the report.
3. Run `.venv\Scripts\python tools\release.py make`. This signs the .exe and fills `release`.
4. Commit everything and push to main. Installed copies pick it up within the hour.

Signing uses the private key `.clearscan\update-signing.key` in your user folder. Back it up
somewhere safe and never commit it. Without it, copies already in use can no longer be updated;
anyone who has it can send them an update. If you fork ClearScan, create your own key with
`tools/release.py keygen` and change `SOURCE` in `clearscan/updater.py`.

### Publishing new malware lists

Installed copies (2.3.0 or later) can get new malware lists without a new ClearScan.exe:

1. Pull, then run `.venv\Scripts\python tools\publish_lists.py --check` and read the summary.
2. Run `.venv\Scripts\python tools\publish_lists.py`. It signs the lists with the same key and puts
   them in `release`.
3. Commit `release` and push to main.

If a list raises a false alarm, add the hash or the rule to `WITHDRAWN` in that file and publish
again. Add rules to `FALSE_ALARMS` in `tools/update_community_rules.py` as well.

The lists use hashes from [ESET Research](https://github.com/eset/malware-ioc) (BSD 2-Clause) and
[Cisco Talos](https://github.com/Cisco-Talos/IOCs) (CC0), and rules from YARA Forge.

To refresh the rules built into the .exe, see `tools/update_community_rules.py`.

## Code

| File | Job |
| --- | --- |
| `clearscan/hashdb.py` | hash database, feed import, MalwareBazaar update |
| `clearscan/rules.py`, `data/rules/` | YARA rules |
| `clearscan/lists.py`, `tools/publish_lists.py` | signed updates of the malware lists |
| `clearscan/scanner.py` | background scanning, decides what is a threat |
| `clearscan/archives.py` | looks inside archives and Office macros |
| `clearscan/signatures.py` | verifies digital signatures through Windows |
| `clearscan/cache.py` | remembers unchanged clean files |
| `clearscan/inventory.py` | startup and running programs |
| `clearscan/watcher.py` | watches Downloads |
| `clearscan/drives.py` | notices, blocks and ejects external drives |
| `clearscan/winsetup.py` | the switches that change Windows |
| `clearscan/quarantine.py` | encrypt, restore, delete |
| `clearscan/cleanup.py` | stops programs and removes startup entries |
| `clearscan/system_files.py` | tells files of Windows from strangers in its folder |
| `clearscan/updater.py`, `tools/release.py` | signed updates of ClearScan itself |
| `clearscan/whitelist.py`, `history.py` | exclusions and log |
| `clearscan/app.py` | connects the parts |
| `clearscan/ui/` | windows, tray icon and dialogs |
| `tools/safe_start.py` | makes the .exe load Windows libraries from Windows only |

The malware hashes in `data/starter_hashes.csv` come from
[Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) (Detection Rule License 1.1). The community rules come from YARA Forge; sources and licences are in
[data/rules/COMMUNITY.md](data/rules/COMMUNITY.md).

## Licence

ClearScan is released under the GNU General Public License 3.0, see [LICENSE](LICENSE). PyQt6 and
some of the community rules require that. Anyone you give the program to may also have its source.
