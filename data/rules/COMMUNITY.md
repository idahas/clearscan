# Community rules

`community.yar.gz` is made by `tools/update_community_rules.py`. Do not edit it by hand.

- Source: [YARA Forge](https://github.com/YARAHQ/yara-forge), package `core`
- Release: 20261213, packaged 2026-12-13
- SHA-256 of `yara-forge-rules-core.zip`: `798f55f48546b5ee37d05b5b848ac875260d4aabb245b4b1f02976df52f337a2`
- Rules: 4628 shipped (plus 3 helper rules), out of 5089 in the package

Changes made here: some rules were left out, and a `rule_set` line was added to each rule. Author, reference and licence lines are unchanged, and the full licence texts are in the comments inside the file (open it with any gzip tool).

## Where the rules come from

| Repository | Licence | Rules |
| --- | --- | ---: |
| [CAPE](https://github.com/kevoreilly/CAPEv2) | GPL 3.0 | 121 |
| [ESET](https://github.com/eset/malware-ioc) | BSD 2-Clause | 56 |
| [FireEye-RT](https://github.com/mandiant/red_team_tool_countermeasures/) | BSD 2-Clause | 143 |
| [GCTI](https://github.com/chronicle/GCTI) | Apache 2.0 | 89 |
| [Malpedia](https://github.com/malpedia/signator-rules/) | CC BY-SA 4.0 | 1620 |
| [Trellix ARC](https://github.com/advanced-threat-research/Yara-Rules/) | Apache 2.0 | 50 |
| [Telekom Security](https://github.com/telekom-security/malware_analysis/) | MIT | 5 |
| [Volexity](https://github.com/volexity/threat-intel) | BSD 2-Clause | 144 |
| [CadoSecurity](https://github.com/mikesxrs/Open-Source-YARA-rules) | Apache 2.0 | 7 |
| [BlackBerry](https://github.com/mikesxrs/Open-Source-YARA-rules) | Apache 2.0 | 20 |
| [Dr4k0nia](https://github.com/dr4k0nia/yara-rules) | Detection Rule License 1.1 | 4 |
| [Elceef](https://github.com/elceef/yara-rulz) | MIT | 16 |
| [Cod3nym](https://github.com/cod3nym/detection-rules/) | Detection Rule License 1.1 | 7 |
| [craiu](https://github.com/craiu/yararules) | GPL 3.0 | 7 |
| [DitekSHen](https://github.com/ditekshen/detection) | BSD 2-Clause | 571 |
| [WithSecureLabs](https://github.com/WithSecureLabs/iocs) | BSD 2-Clause | 24 |
| [SEKOIA](https://github.com/SEKOIA-IO/Community) | Detection Rule License 1.1 | 694 |
| [Synacktiv](https://github.com/synacktiv/synacktiv-rules) | Detection Rule License 1.1 | 3 |
| [Signature Base](https://github.com/Neo23x0/signature-base) | Detection Rule License 1.1 | 1039 |
| [Signature Base](https://github.com/Neo23x0/signature-base) | BSD 2-Clause | 5 |
| [Signature Base](https://github.com/Neo23x0/signature-base) | CC BY 4.0 | 5 |
| [Signature Base](https://github.com/Neo23x0/signature-base) | MIT | 1 |

## Left out

- licence: 417
- false alarm: 41

No licence that allows passing the rules on:

- [R3c0nst](https://github.com/fboldewin/YARA-rules/): 15
- [DelivrTo](https://github.com/delivr-to/detections): 2
- [Arkbird SOLG](https://github.com/StrangerealIntel/DailyIOC): 123
- [SecuInfra](https://github.com/SIFalcon/Detection): 33
- [RussianPanda](https://github.com/RussianPanda95/Yara-Rules): 102
- [Check Point](https://github.com/mikesxrs/Open-Source-YARA-rules): 4
- [BlackBerry](https://github.com/mikesxrs/Open-Source-YARA-rules): 1
- [Cluster25](https://github.com/mikesxrs/Open-Source-YARA-rules): 8
- [Microsoft](https://github.com/mikesxrs/Open-Source-YARA-rules): 1
- [NCSC](https://github.com/mikesxrs/Open-Source-YARA-rules): 8
- [EmbeeResearch](https://github.com/embee-research/Yara-detection-rules/): 34
- [AvastTI](https://github.com/avast/ioc): 30
- [SBousseaden](https://github.com/sbousseaden/YaraHunts/): 17
- [HarfangLab](https://github.com/HarfangLab/iocs): 38
- [ArtifactDrop](https://github.com/matthieugras/artifact-drop/): 1

Aimed at ordinary software (reasons are in the tool):

- `CAPE_Themida`
- `DITEKSHEN_INDICATOR_OSX_RMM_Dwagent`
- `DITEKSHEN_INDICATOR_RMM_Aeroadmin`
- `DITEKSHEN_INDICATOR_RMM_Aeroadmin_CERT`
- `DITEKSHEN_INDICATOR_RMM_Atera`
- `DITEKSHEN_INDICATOR_RMM_Atera_CERT`
- `DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect`
- `DITEKSHEN_INDICATOR_RMM_Connectwise_Screenconnect_CERT`
- `DITEKSHEN_INDICATOR_RMM_Dwagent_CERT`
- `DITEKSHEN_INDICATOR_RMM_Dwagent_Screencapture`
- `DITEKSHEN_INDICATOR_RMM_Dwagent_Soundcapture`
- `DITEKSHEN_INDICATOR_RMM_Dwagentlib`
- `DITEKSHEN_INDICATOR_RMM_Dwagentsvc`
- `DITEKSHEN_INDICATOR_RMM_Fleetdeck_Agent`
- `DITEKSHEN_INDICATOR_RMM_Fleetdeck_CERT`
- `DITEKSHEN_INDICATOR_RMM_Fleetdeck_Commander`
- `DITEKSHEN_INDICATOR_RMM_Fleetdeck_Commander_Launcher`
- `DITEKSHEN_INDICATOR_RMM_Fleetdeck_Commander_SVC`
- `DITEKSHEN_INDICATOR_RMM_Manageengine_Zohomeeting`
- `DITEKSHEN_INDICATOR_RMM_Meshagent`
- `DITEKSHEN_INDICATOR_RMM_Meshagent_CERT`
- `DITEKSHEN_INDICATOR_RMM_Pdqconnect_Agent`
- `DITEKSHEN_INDICATOR_RMM_Pdqconnect_Agent_CERT`
- `DITEKSHEN_INDICATOR_RMM_Pulseway_CERT`
- `DITEKSHEN_INDICATOR_RMM_Pulseway_Pcmontasksrv`
- `DITEKSHEN_INDICATOR_RMM_Pulseway_Remotedesktop`
- `DITEKSHEN_INDICATOR_RMM_Splashtopstreamer`
- `DITEKSHEN_INDICATOR_RMM_Splashtopstreamer_CERT`
- `DITEKSHEN_INDICATOR_TOOL_Dontsleep`
- `DITEKSHEN_INDICATOR_TOOL_ENC_Diskcryptor`
- `DITEKSHEN_INDICATOR_TOOL_HFS_Webserver`
- `DITEKSHEN_INDICATOR_TOOL_Ngrok`
- `DITEKSHEN_INDICATOR_TOOL_Ngrokgo`
- `MALPEDIA_Win_Yokai_Auto`
- `SEKOIA_Tool_Cheat_Engine`
- `SEKOIA_Tool_Nping_Strings`
- `SEKOIA_Tool_Nssm_Strings`
- `SEKOIA_Tool_Paexec_Strings`
- `SEKOIA_Tool_Tacticalrmm_Installer_Strings`
- `SEKOIA_Tool_Win_Snap2Html`
- `TELEKOM_SECURITY_Get_Windows_Proxy_Configuration`
