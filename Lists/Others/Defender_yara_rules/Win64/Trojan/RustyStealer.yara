rule Trojan_Win64_RustyStealer_GB_2147907926_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.GB!MTB"
        threat_id = "2147907926"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = "pastebin.com/raw/" ascii //weight: 5
        $x_5_2 = {73 6e 69 70 70 65 74 2e 68 6f 73 74 2f ?? ?? ?? ?? ?? ?? 2f 72 61 77 75 ?? 5b 44 45 42 55 47 5d}  //weight: 5, accuracy: Low
        $x_1_3 = "cmd.exe /e:ON /v:OFF /d /c" ascii //weight: 1
        $x_1_4 = "upd152b_rs.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_A_2147912272_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.A!MTB"
        threat_id = "2147912272"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {49 b8 94 1b b6 da b6 79 56 21 4c 03 40 10 49 b9 46 1e 79 22 5e 0d 8a 37 4c 03 48 18 49 ba 8e 3f 1f b2 59 7a 34 e8}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_A_2147912272_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.A!MTB"
        threat_id = "2147912272"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {29 c1 f7 d0 41 89 c7 41 21 cf 66 0f bc c0 0f b7 c0 48 c1 e0 05 48 89 fe 48 29 c6 48 8b 56 f0 4c 8b 46 f8}  //weight: 1, accuracy: High
        $x_1_2 = "encryptedPassword" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_A_2147912272_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.A!MTB"
        threat_id = "2147912272"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "SELECT id,job_type,payload,status,attempt,created_at,updated_at FROM received_jobs WHERE status NOT IN ('succeeded','failed') ORDER BY created_at" ascii //weight: 30
        $x_20_2 = "Programs/Guarda/Guarda.exeGuarda/Guarda.exeMonero GUI Wallet/monero-wallet-gui.exePrograms/Monero GUI Wallet/monero-wallet-gui.exeBitcoin/bitcoin-qt" ascii //weight: 20
        $x_10_3 = "Brave-Browser/User DataYandex/YandexBrowser/User DataOpera Software/Opera StableMozilla" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_ZX_2147913787_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.ZX!MTB"
        threat_id = "2147913787"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 89 e0 45 21 d8 42 33 3c 82 33 79 e8 45 89 e0 41 c1 e8 18 45 89 f1 41 c1 e9 10 45 21 d9 46 8b 3c 8e 47 33 3c 82 41 89 e8 41 c1 e8 08 45 21 d8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_GPXB_2147938495_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.GPXB!MTB"
        threat_id = "2147938495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Prysmax Stealer Cookies" ascii //weight: 2
        $x_2_2 = "Windows DefenderC:\\Program Files\\Windows DefenderKasperskyC:\\Program Files (x86)\\Kaspersky LabAvast" ascii //weight: 2
        $x_1_3 = "LOCALAPPDATAsrc/modules/cookies.rs" ascii //weight: 1
        $x_1_4 = "chromeGoogle\\Chrome\\Application\\chrome.exeGoogle\\Chrome\\User Dataedge" ascii //weight: 1
        $x_1_5 = "schtasks/Delete/TN/Create/SC/RLHIGHEST/RUNT AUTHORITY\\SYSTEM/TR[CLIPPER]" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_RCB_2147938566_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.RCB!MTB"
        threat_id = "2147938566"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 39 d5 0f 83 fe 00 00 00 49 83 fd 40 0f 83 e8 00 00 00 42 32 34 28 42 88 b4 2c c0 01 00 00 eb ac}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_MMR_2147939052_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.MMR!MTB"
        threat_id = "2147939052"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cmd/C96.9.125.200" ascii //weight: 1
        $x_1_2 = "Users\\Public\\Libraries\\systemhelper.exe" ascii //weight: 1
        $x_1_3 = "revshell.pdb" ascii //weight: 1
        $x_1_4 = "RustBacktraceMutex" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_SMW_2147941644_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.SMW!MTB"
        threat_id = "2147941644"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8b 44 11 08 4c 33 44 08 08 4c 89 84 0d 48 24 00 00 48 83 c1 08 48 83 f9 50 72 e4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_IDK_2147948755_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.IDK!MTB"
        threat_id = "2147948755"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Set-MpPreference -DisableRealtimeMonitoring" ascii //weight: 1
        $x_1_2 = "DontStopIfGoingOnBatteries" ascii //weight: 1
        $x_1_3 = "Telegram notification sent successfully" ascii //weight: 1
        $x_1_4 = "Payload execution failed" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_GXL_2147956082_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.GXL!MTB"
        threat_id = "2147956082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "discord_control.pdb" ascii //weight: 1
        $x_1_2 = "missionsL3B" ascii //weight: 1
        $x_1_3 = "reactionuespemosarenegylmodnarodsetybdet" ascii //weight: 1
        $x_1_4 = "idalert_system_mesrule_trigger" ascii //weight: 1
        $x_1_5 = "Asec-websocket-vesec-websocket-kebsocket-protocolsec" ascii //weight: 1
        $x_1_6 = "GetAdaptersAddresses" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_PB_2147956812_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.PB!MTB"
        threat_id = "2147956812"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "rust_stealer_xss.pdb" ascii //weight: 5
        $x_2_2 = "Chromium7StarAmigoBrave-BrowserBraveSoftwareCentBrowserChedotChrome SxSGoogleBrowserCocCocDragonComodo" ascii //weight: 2
        $x_2_3 = "Epic Privacy BrowserChromeKometaOrbitumSputnikTorchUranuCozMediaVivaldiAtomMail.RuOpera" ascii //weight: 2
        $x_2_4 = "SoftwareOpera StableOpera GX StableMappleStudioChromePlusIridiumsleipnir5settingsCatalinaGroupCitrioCoowooliebaoQip Surf360Browser" ascii //weight: 2
        $x_2_5 = "encryptedUsernamencryptedPasswore" ascii //weight: 2
        $x_2_6 = "src\\chromium\\decryption_core.rs" ascii //weight: 2
        $x_2_7 = "LOCALAPPDATAsrc\\chromium\\dumper.rs" ascii //weight: 2
        $x_1_8 = "APPDATAsrc\\firefox\\firefox.rs" ascii //weight: 1
        $x_1_9 = "src\\messengers\\skype.rs" ascii //weight: 1
        $x_1_10 = "src\\messengers\\telegram.rs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_NSA_2147961155_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.NSA!MTB"
        threat_id = "2147961155"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "McAfeeMcAfee\\Endpoint Security" ascii //weight: 1
        $x_1_2 = "Panda SecurityPandaPanda Security\\Protection" ascii //weight: 1
        $x_1_3 = "CylanceCylancePROTECTCylance\\Desktop" ascii //weight: 1
        $x_1_4 = "ESETESET SecurityESET\\ESET SecurityESET\\ESET Endpoint Security" ascii //weight: 1
        $x_1_5 = "AvastAvast AntivirusAVAST Software\\AvastAVAST Software\\Persistent Data\\Avast\\avast5.ini" ascii //weight: 1
        $x_2_6 = "No detections foundPROGRAMDATAC:\\ProgramData" ascii //weight: 2
        $x_1_7 = "MalwarebytesMalwarebytes\\MBAMService" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_A_2147962353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.A!AMTB"
        threat_id = "2147962353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "src\\modules\\persist.rs" ascii //weight: 2
        $x_2_2 = "src\\modules\\interface.rs" ascii //weight: 2
        $x_1_3 = "src\\modules\\detect_av.rsh" ascii //weight: 1
        $x_1_4 = "No detections found" ascii //weight: 1
        $x_1_5 = "stable-x86_64-pc-windows-msvc" ascii //weight: 1
        $x_1_6 = "ESETESET SecurityESET\\ESET SecurityESET\\ESET Endpoint Security" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 4 of ($x_1_*))) or
            ((2 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_RustyStealer_AH_2147964911_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.AH!MTB"
        threat_id = "2147964911"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Simple stub started at" ascii //weight: 10
        $x_20_2 = "Payload read successfully, size:" ascii //weight: 20
        $x_30_3 = "C:\\temp\\debug_simple.txt" ascii //weight: 30
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_GXH_2147965873_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.GXH!MTB"
        threat_id = "2147965873"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {40 8a 2c 1f 40 30 f5 48 3b bc 24 ?? ?? ?? ?? ?? ?? 4c 89 e9 e8 ?? ?? ?? ?? 48 8b 84 24 ?? ?? ?? ?? 40 88 2c 38 48 ff c7 48 89 bc 24 ?? ?? ?? ?? 40 0f b6 c6 6b f0 9d 40 80 c6 32 48 83 ff 0f}  //weight: 10, accuracy: Low
        $x_1_2 = "ClipboardServer.exe" ascii //weight: 1
        $x_1_3 = "AmsiScanBuffer" ascii //weight: 1
        $x_1_4 = "cmd.exe /e:ON /v:OFF /d /c \"batch file arguments are invalid" ascii //weight: 1
        $x_1_5 = "KillTimer" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_ABRS_2147966530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.ABRS!MTB"
        threat_id = "2147966530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 d2 f7 f6 8d 42 01 8a 04 03 41 30 44 0d ?? 48 ff c1 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_ABRS_2147966530_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.ABRS!MTB"
        threat_id = "2147966530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {31 d2 41 f7 f5 8d 42 01 41 0f b6 04 01 30 04 0b 48 83 c1 01 44 39 c1 89 c8 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_ABRS_2147966530_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.ABRS!MTB"
        threat_id = "2147966530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 39 f9 89 c8 ?? ?? 31 d2 f7 ?? 8d 42 01 8a 04 [0-2] 30 04 0c 48 ff c1}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_PGRS_2147966699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.PGRS!MTB"
        threat_id = "2147966699"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {89 c8 73 13 31 d2 f7 f6 8d 42 01 8a 04 03 41 30 04 0e 48 ff c1 eb}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_ZOF_2147966780_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.ZOF!MTB"
        threat_id = "2147966780"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {31 d2 f7 f7 8d 42 01 41 0f b6 44 05 00 41 30 04 08 48 83 c1 01 44 39 c9 89 c8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_VGX_2147967400_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.VGX!MTB"
        threat_id = "2147967400"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 ff 8d f8 01 00 00 31 c0 48 8b 8d f0 01 00 00 8a 14 01 30 94 05 10 02 00 00 48 ff c0 48 83 f8 10 75 ed}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_VGK_2147967988_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.VGK!MTB"
        threat_id = "2147967988"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 83 ff 0b 77 29 48 8d 0c 3e e8 [0-4] 0f b6 0c 1f 0f b7 54 1f 01 c1 e2 08 01 d1 81 c1 [0-4] 31 c1 89 4c 3c 40 48 83 c7 04 eb d1}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_MK_2147968836_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.MK!MTB"
        threat_id = "2147968836"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "crystalxrat.net" ascii //weight: 15
        $x_10_2 = "killerdefender_excluderdisable_task_manager" ascii //weight: 10
        $x_5_3 = "client/src/stealth/antiforensics.rs" ascii //weight: 5
        $x_3_4 = "client/src/persist/comhijack.rs" ascii //weight: 3
        $x_2_5 = "client/src/steal/mod.rs" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_GDK_2147969935_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.GDK!MTB"
        threat_id = "2147969935"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {6a 03 41 5c 6a 02 41 5e 4c 8b 2d ?? ?? ?? ?? 4c 8b 8d ?? ?? ?? ?? 41 83 ec ?? ?? ?? 4c 89 7c 24 ?? 44 89 f1 ba ?? ?? ?? ?? 45 31 c0 4c 89 ce 41 ff d5}  //weight: 5, accuracy: Low
        $x_5_2 = {b9 80 00 00 00 31 c0 48 89 d7 f3 ab 4c 8d 85 ?? ?? ?? ?? 41 c7 00 ?? ?? ?? ?? 31 c9 ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_PAHM_2147970911_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.PAHM!MTB"
        threat_id = "2147970911"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 39 c2 74 ?? 4c 39 c1 0f 84 ?? ?? ?? ?? 46 8a 0c 07 46 30 0c 00 49 ff c0 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_PAHN_2147970912_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.PAHN!MTB"
        threat_id = "2147970912"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 0f 10 04 06 41 0f 10 4c 06 10 41 0f 10 14 07 0f 57 d0 41 0f 10 44 07 10 0f 57 c1 41 0f 11 14 07 41 0f 11 44 07 10 48 83 c0 20 48 39 c1 75}  //weight: 5, accuracy: High
        $x_3_2 = {48 39 ca 0f 84 ?? ?? ?? ?? 48 39 d9 0f 83 ?? ?? ?? ?? 41 0f b6 04 0e 41 30 04 0f 48 ff c1 48 39 cb 75}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_ARST_2147970953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.ARST!MTB"
        threat_id = "2147970953"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 89 d2 c1 ea 18 41 32 54 0c ff 45 8b 4c 0c f1 41 88 54 0c ff 45 89 d3 41 c1 eb 10 45 32 5c 0c fe 45 88 5c 0c fe 41 8b 74 0c fa 44 31 ce 41 89 74 0c fa 41 32 54 0c f8 41 88 54 0c f8 45 30 c3 45 88 5c 0c f7 44 31 d6 41 89 74 0c f3 45 89 c8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_NR_2147971204_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.NR!MTB"
        threat_id = "2147971204"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Reused P4ssw0rds" ascii //weight: 1
        $x_2_2 = "schtasks /createschtasks /run /tschtasks /deleteipconfig /displa" ascii //weight: 2
        $x_2_3 = "tracesteale1" ascii //weight: 2
        $x_1_4 = "powersheH" ascii //weight: 1
        $x_1_5 = "cookies" ascii //weight: 1
        $x_1_6 = "payload" ascii //weight: 1
        $x_1_7 = "p4ssw0rd reused across multiple sites" ascii //weight: 1
        $x_1_8 = "HIDDEN" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_PAHO_2147972082_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.PAHO!MTB"
        threat_id = "2147972082"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 89 c1 44 8a 14 10 89 c1 80 e1 03 41 d2 ca 41 83 e1 0f 43 8a 0c 01 80 e1 0f 44 30 d1 88 0c 3e 48 ff c7 48 ff c0 48 3d}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_FUA_2147973619_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.FUA!MTB"
        threat_id = "2147973619"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 bf 20 00 00 00 8b f2 8b d9 4c 8b 48 18 4c 03 cf 33 ed 4d 8b 01 4d 85 c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_AA_2147977752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.AA!MTB"
        threat_id = "2147977752"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {8a 04 3a 49 8b 0a 42 30 04 19 41 8d 49 ?? 45 33 c9 49 8d 43 ?? 41 3b 4a 08 44 0f 4c c9 45 33 db 48 ff c7 41 3b 4a ?? 4c 0f 4c d8 48 3b fb}  //weight: 4, accuracy: Low
        $x_6_2 = {48 89 f1 4c 89 c2 4d 89 c8 4c 8d 0d ?? ?? ?? ?? ?? ?? ?? ?? ?? 89 f1 f7 d9 83 e1}  //weight: 6, accuracy: Low
        $x_10_3 = "assets/content.ts-B6XGI__y.js" ascii //weight: 10
        $x_2_4 = "agent poll decode error:" ascii //weight: 2
        $x_8_5 = "assets/background.ts-D6ogNSgd.js" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_NB_2147980223_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer.NB!MTB"
        threat_id = "2147980223"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {b9 ce 00 00 00 48 89 d7 48 89 c6 f3 a4 8b 03 8b 4b 03 89 8d ?? ?? 00 00 89 85 ?? ?? 00 00 48 8d 85 7a 3a 00 00 4c 89 40 f6 44 88 70 fe 44 88 78 ff b9 ce 00 00 00 48 89 c7 48 89 d6 f3 a4 8a 8d ?? ?? 00 00 88 88 ce 00 00 00}  //weight: 2, accuracy: Low
        $x_2_2 = {4c 8b 40 9d 44 8a 70 a5 44 8a 78 a6 48 8d b5 ?? ?? 00 00 48 8d 85 ?? ?? 00 00 b9 d6 00 00 00 48 89 c7 f3 a4 48 8d bd f0 3d 00 00 b9 d6 00 00 00 48 89 c6 f3 a4 49 83 f8 03}  //weight: 2, accuracy: Low
        $x_1_3 = "Login Data" ascii //weight: 1
        $x_1_4 = "uploaded screenshot" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RustyStealer_2147985014_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RustyStealer!atmn"
        threat_id = "2147985014"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RustyStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "--rig-id miner" ascii //weight: 3
        $x_3_2 = "schtasks/create/tndl/tr\"C:\\Program Files\\Internet Explorer\\dl.bat\"/sconlogon/RUsystem" ascii //weight: 3
        $x_1_3 = "\\AppData\\Local\\Microsoft\\Windows\\Caches\\svchost.exe" ascii //weight: 1
        $x_1_4 = "Add-MpPreference -ExclusionPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

