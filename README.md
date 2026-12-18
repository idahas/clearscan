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

ClearScan never removes files from the Windows folder, because a false alarm there could stop the
computer from starting. It still reports them.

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

### Updating the malware list

The .exe comes with detection rules and a small starter list of known malware. Under
**Malware list** you can add more:

- paste a free MalwareBazaar key from <https://auth.abuse.ch/> and click **Update now**. After
  that the list refreshes once a day while ClearScan is open.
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
| Update the malware list once a day | on | only does something once you have added a key |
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

To refresh the community rules, see `tools/update_community_rules.py`.

## Code

| File | Job |
| --- | --- |
| `clearscan/hashdb.py` | hash database, feed import, MalwareBazaar update |
| `clearscan/rules.py`, `data/rules/` | YARA rules |
| `clearscan/scanner.py` | background scanning, decides what is a threat |
| `clearscan/archives.py` | looks inside archives and Office macros |
| `clearscan/signatures.py` | verifies digital signatures through Windows |
| `clearscan/cache.py` | remembers unchanged clean files |
| `clearscan/inventory.py` | startup and running programs |
| `clearscan/watcher.py` | watches Downloads |
| `clearscan/drives.py` | notices, blocks and ejects external drives |
| `clearscan/winsetup.py` | the switches that change Windows |
| `clearscan/quarantine.py` | encrypt, restore, delete |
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
