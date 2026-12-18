/*
    ClearScan starter rules.

    meta.title and meta.description are shown to the user, so keep them in plain English.
    severity is "high" or "medium".
    unless_signed = true means: ClearScan drops the finding if Windows confirms that the file has
    a valid signature.

    Variables ClearScan sets for every file:
      filename       file name with extension
      extension      extension in lower case, without the dot
      in_system_dir  true for files inside the Windows folder

    Put your own .yar files in ClearScan_Data/rules; they load at the next start.
*/

import "pe"

private rule IsScript
{
    condition:
        filesize < 5MB and
        extension matches /^(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|sct)$/
}

private rule IsProgram
{
    // Signed or not: anyone can paste a signature block into a file, so seeing one proves nothing.
    condition:
        uint16(0) == 0x5A4D and pe.is_pe
}

rule EICAR_Test_File
{
    meta:
        title = "EICAR antivirus test file"
        description = "A harmless file that every antivirus agrees to detect. It proves that scanning works."
        severity = "high"
    strings:
        $start = { 58 35 4F 21 50 25 40 41 50 }
        $label = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $start at 0 and $label and filesize < 1KB
}

rule Disguised_Double_Extension
{
    meta:
        title = "Program disguised as a document"
        description = "The name makes a program look like a document or picture, a common trick in email scams."
        severity = "high"
    condition:
        filename matches /\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|mp3|mp4|avi)[ _]*\.(exe|scr|com|pif|bat|cmd|vbs|vbe|jse|wsf|hta)$/i
}

rule Disguised_Reversed_Name
{
    meta:
        title = "File name hides its real type"
        description = "The name contains an invisible character that reverses text, used to hide a program's real extension."
        severity = "high"
    condition:
        filename contains "\xe2\x80\xae"
}

rule Fake_Windows_Program
{
    meta:
        title = "Program pretending to be part of Windows"
        description = "It uses the name of a core Windows program, but it is in the wrong folder and is not signed."
        severity = "high"
        unless_signed = true
    condition:
        IsProgram and not in_system_dir and
        filename matches /^(svchost|lsass|csrss|winlogon|services|smss|wininit|spoolsv|taskhostw|dwm)\.exe$/i
}

rule PowerShell_Hidden_Encoded
{
    meta:
        title = "Hidden, scrambled PowerShell command"
        description = "The script starts PowerShell in a hidden window with an encoded command, so you cannot see what it does."
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $encoded = /\s[-\/]e(nc|ncodedcommand|c)?\s+["']?[A-Za-z0-9+\/]{40,}/ nocase
        $hidden = /\s[-\/]w(in|indowstyle)?\s+["']?(hidden|1)\b/ nocase
    condition:
        IsScript and all of them
}

rule PowerShell_Download_And_Run
{
    meta:
        title = "Script that downloads and runs code"
        description = "It downloads code from the internet and runs it while bypassing PowerShell's safety checks. Some real installers do this too."
        severity = "medium"
    strings:
        $get1 = "DownloadString" nocase
        $get2 = "DownloadFile" nocase
        $get3 = "DownloadData" nocase
        $get4 = "Invoke-WebRequest" nocase
        $run1 = "Invoke-Expression" nocase
        $run2 = /\biex\b/ nocase
        $run3 = "Reflection.Assembly]::Load" nocase
        $evade1 = /-w(in|indowstyle)?\s+["']?hidden/ nocase
        $evade2 = /-(ep|exec|executionpolicy)\s+["']?bypass/ nocase
        $evade3 = "AmsiUtils" nocase
    condition:
        IsScript and any of ($get*) and any of ($run*) and any of ($evade*)
}

rule Script_Obfuscated_Dropper
{
    meta:
        title = "Scrambled script that can run programs"
        description = "The script hides its contents and can start other programs, typical of malicious email attachments."
        severity = "high"
    strings:
        $shell1 = "WScript.Shell" nocase
        $shell2 = "Shell.Application" nocase
        $net1 = "MSXML2.XMLHTTP" nocase
        $net2 = "WinHttp.WinHttpRequest" nocase
        $net3 = "ADODB.Stream" nocase
        $hide1 = /(String\.fromCharCode|unescape|eval|execute|executeglobal)\s*\(/ nocase
        $hide2 = /(chrw?\s*\(\s*\d+\s*\)\s*&\s*){6}/ nocase
        $hide3 = /(\\x[0-9a-f]{2}){30}/ nocase
    condition:
        // Windows ships scripts of its own that look like this, such as slmgr.vbs.
        IsScript and not in_system_dir and
        any of ($shell*) and any of ($net*) and any of ($hide*)
}

rule Script_Embedded_Program
{
    meta:
        title = "Script with a program hidden inside"
        description = "A complete Windows program is stored as scrambled text inside this script."
        severity = "medium"
    strings:
        $mz1 = "TVqQAAMAAAAEAAAA"
        $mz2 = "TVpQAAIAAAAEAA8A"
        $mz3 = "4D5A90000300000004000000" nocase
        $write1 = "WriteAllBytes" nocase
        $write2 = "FromBase64String" nocase
        $write3 = "ADODB.Stream" nocase
        $write4 = "certutil" nocase
    condition:
        IsScript and any of ($mz*) and any of ($write*)
}

rule Script_Reverse_Shell
{
    meta:
        title = "Remote control script"
        description = "The script connects to another computer and lets it run commands on this one."
        severity = "high"
    strings:
        $bash = /bash\s+-i\s+>&\s*\/dev\/tcp\/[^\s\/]+\/\d+/
        $ps1 = "Net.Sockets.TCPClient" nocase
        $ps2 = ".GetStream()" nocase
        $ps3 = /\b(iex|Invoke-Expression)\b/ nocase
    condition:
        (filesize < 1MB and $bash and extension matches /^(sh|bash|py|pl|php)$/) or
        (IsScript and all of ($ps*))
}

rule Office_Macro_Autorun
{
    meta:
        title = "Office document that runs commands when opened"
        description = "A macro starts by itself when the document opens and can launch other programs."
        severity = "high"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $auto4 = "Auto_Open" nocase
        $run1 = "WScript.Shell" nocase
        $run2 = "powershell" nocase
        $run3 = "URLDownloadToFile" nocase
        $run4 = "cmd.exe" nocase
    condition:
        uint32be(0) == 0xD0CF11E0 and extension matches /^(doc|dot|xls|xlt|xla|ppt)$/ and
        any of ($auto*) and any of ($run*)
}

rule Web_Shell_PHP
{
    meta:
        title = "Web server backdoor"
        description = "This web page lets anyone who visits it run commands on the server."
        severity = "high"
    strings:
        $run = /\b(eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*((base64_decode|gzinflate|str_rot13|stripslashes)\s*\(\s*)*\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
    condition:
        filesize < 2MB and extension matches /^(php\d?|phtml|phar|inc)$/ and $run
}

rule Ransomware_Destroys_Backups
{
    meta:
        title = "Ransomware behaviour"
        description = "It contains commands that delete Windows backups and switch off recovery, as ransomware does before locking files."
        severity = "high"
        unless_signed = true
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/ nocase ascii wide
        $b = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
        $c = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)/ nocase ascii wide
        $d = /bcdedit(\.exe)?\s+\/set\s+(\{default\}\s+)?recoveryenabled\s+no/ nocase ascii wide
        $e = /bootstatuspolicy\s+ignoreallfailures/ nocase ascii wide
    condition:
        (IsScript or IsProgram) and 2 of them
}

rule Ransom_Note
{
    meta:
        title = "Ransom note"
        description = "A message demanding payment to unlock files. Ransomware may have run on this computer."
        severity = "high"
    strings:
        $lock1 = /your (personal |important )?(files|documents|data) (have been|are|were) (encrypted|locked)/ nocase
        $pay1 = "bitcoin" nocase
        $pay2 = "monero" nocase
        $pay3 = ".onion" nocase
        $act1 = "decrypt" nocase
        $act2 = "private key" nocase
        $threat1 = /do not (rename|try to (decrypt|recover)|modify)/ nocase
        $threat2 = /(price|payment|ransom) will (be )?(double|increase)/ nocase
        $threat3 = /permanently (lost|deleted)/ nocase
    condition:
        filesize < 64KB and extension matches /^(txt|html?|hta|rtf)$/ and
        $lock1 and any of ($pay*) and any of ($act*) and any of ($threat*)
}

rule Password_Stealer_Mimikatz
{
    meta:
        title = "Password stealing tool"
        description = "Matches Mimikatz, a tool that extracts Windows passwords from memory."
        severity = "high"
        unless_signed = true
    strings:
        $a = "sekurlsa::logonpasswords" nocase ascii wide
        $b = "gentilkiwi" nocase ascii wide
        $c = "lsadump::" nocase ascii wide
        $d = "kerberos::golden" nocase ascii wide
        $e = "Invoke-Mimikatz" nocase
    condition:
        (IsScript or IsProgram) and 2 of them
}

rule Program_Keylogger
{
    meta:
        title = "Possible keylogger"
        description = "An unsigned program that can record key presses, start with Windows and send data out."
        severity = "medium"
        unless_signed = true
    strings:
        $key1 = "GetAsyncKeyState"
        $key2 = "SetWindowsHookEx"
        $window = "GetForegroundWindow"
        $start = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii wide
        $log = /key(log|stroke)/ nocase ascii wide
        $send1 = "InternetOpen"
        $send2 = "smtp" nocase ascii wide
        $send3 = "api.telegram.org" ascii wide
    condition:
        IsProgram and filesize < 20MB and any of ($key*) and
        $window and $start and $log and any of ($send*)
}

rule Program_Code_Injection
{
    meta:
        title = "Program that injects code into others"
        description = "A small unsigned program able to insert code into other running programs, often used to hide malware."
        severity = "medium"
        unless_signed = true
    condition:
        IsProgram and not in_system_dir and filesize < 500KB and
        pe.imports("kernel32.dll", "OpenProcess") and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "CreateRemoteThread")
}

rule Crypto_Miner
{
    meta:
        title = "Cryptocurrency miner"
        description = "It uses your computer's power to mine cryptocurrency. Remove it unless you installed it yourself."
        severity = "medium"
        unless_signed = true
    strings:
        $pool = /stratum\+(tcp|ssl):\/\// ascii wide
        $a = "xmrig" nocase ascii wide
        $b = "donate-level" ascii wide
        $c = "cryptonight" nocase ascii wide
        $d = "randomx" nocase ascii wide
    condition:
        (IsScript or IsProgram) and $pool and 2 of ($a, $b, $c, $d)
}

// ClearScan unpacks Office macros itself and names the readable source "<file> (macros)".
rule Office_Macro_Source_Autorun
{
    meta:
        title = "Office document that runs commands when opened"
        description = "A macro starts by itself when the document opens or closes and can launch other programs or download files."
        severity = "high"
    strings:
        $auto = /\bSub\s+(Auto_?(Open|Exec|Close|Exit|New)|Document_(Open|New|Close)|Workbook_(Open|Activate|BeforeClose))\s*\(/ nocase
        $strong1 = "powershell" nocase
        $strong2 = "URLDownloadToFile" nocase
        $strong3 = /\bcmd(\.exe)?\s+\/[ck]\b/ nocase
        $strong4 = "Win32_Process" nocase
        $strong5 = /\b(mshta|regsvr32|certutil|bitsadmin)\b/ nocase
        $strong6 = "VirtualAlloc" nocase
        $weak1 = "WScript.Shell" nocase
        $weak2 = "Shell.Application" nocase
        $weak3 = "ADODB.Stream" nocase
        $weak4 = /(MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest)/ nocase
        $weak5 = /[^.\w]Shell\s*\(?\s*["A-Za-z]/ nocase
    condition:
        filename endswith " (macros)" and $auto and (any of ($strong*) or 2 of ($weak*))
}

rule Office_Macro_Source_Scrambled
{
    meta:
        title = "Office document with a hidden, self-starting macro"
        description = "A macro starts by itself when the document opens, and the text it uses to start programs is scrambled."
        severity = "medium"
    strings:
        $auto = /\bSub\s+(Auto_?(Open|Exec|Close|Exit|New)|Document_(Open|New|Close)|Workbook_(Open|Activate|BeforeClose))\s*\(/ nocase
        $run1 = "CreateObject" nocase
        $run2 = "GetObject" nocase
        $run3 = /\bShell\b/ nocase
        $run4 = "CallByName" nocase
        $hide1 = /(chr[bw]?\$?\s*\(\s*(&H)?[0-9A-F]+\s*\)\s*[&+]\s*){6}/ nocase
        $hide2 = "StrReverse" nocase
        $hide3 = /("[^"\r\n]{1,3}"\s*[&+]\s*){8}/
    condition:
        filename endswith " (macros)" and $auto and any of ($run*) and any of ($hide*)
}
