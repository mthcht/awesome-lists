rule Trojan_Win64_Keylogger_BH_2147844444_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.BH!MTB"
        threat_id = "2147844444"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[BACKSPACE]" ascii //weight: 1
        $x_1_2 = "[ENTER]" ascii //weight: 1
        $x_1_3 = "[PG UP]" ascii //weight: 1
        $x_1_4 = "[PG DN]" ascii //weight: 1
        $x_1_5 = "[HOME]" ascii //weight: 1
        $x_1_6 = "[RIGHT]" ascii //weight: 1
        $x_1_7 = "[DOWN]" ascii //weight: 1
        $x_1_8 = "[PRINT]" ascii //weight: 1
        $x_1_9 = "[PRT SC]" ascii //weight: 1
        $x_1_10 = "[INSERT]" ascii //weight: 1
        $x_1_11 = "[DELETE]" ascii //weight: 1
        $x_1_12 = "[WIN KEY]" ascii //weight: 1
        $x_1_13 = "[CTRL]" ascii //weight: 1
        $x_1_14 = "Hook procedure has been installed successfully" ascii //weight: 1
        $x_1_15 = "Keylogger is up and running" ascii //weight: 1
        $x_1_16 = "Cannot uninstall the hook procedure" ascii //weight: 1
        $x_1_17 = "Hook procedure has been uninstalled successfully" ascii //weight: 1
        $x_1_18 = "Downloads\\mals\\winkl\\keylogger\\src\\Keylogger\\x64\\Release\\Keylogger.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_RR_2147895939_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.RR!MTB"
        threat_id = "2147895939"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "AFDK\\AFDK\\x64\\Release\\AFDK.pdb" ascii //weight: 2
        $x_1_2 = "3301Kira" ascii //weight: 1
        $x_5_3 = "Software\\def9b6cd3f2b0c43097dfbc918862b82" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_RB_2147896980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.RB!MTB"
        threat_id = "2147896980"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "3301Kira" ascii //weight: 5
        $x_5_2 = "Software\\def9b6cd3f2b0c43097dfbc918862b82" wide //weight: 5
        $x_1_3 = "keylogger save OK" wide //weight: 1
        $x_1_4 = "Keylogger is up and running" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_5_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Keylogger_MK_2147959700_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.MK!MTB"
        threat_id = "2147959700"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {bb 08 00 00 00 66 c1 ee 0f 8b cb ff 15 ?? ?? ?? ?? 0f b7 f8 66 c1 ef 0f 40 84 ff 0f 84 ?? ?? ?? ?? 8b cb 42 80 3c 29}  //weight: 20, accuracy: Low
        $x_10_2 = {41 ff c7 b8 89 88 88 88 41 f7 ef 41 03 d7 c1 fa 05 8b c2 c1 e8 1f 03 d0 6b c2 3c 44 3b f8}  //weight: 10, accuracy: High
        $x_3_3 = "/bot%s/sendMessage" wide //weight: 3
        $x_2_4 = "GetClipboardData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_MK_2147959700_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.MK!MTB"
        threat_id = "2147959700"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_25_1 = {48 8b 85 e8 14 00 00 8b 40 04 c1 e0 10 89 85 e4 14 00 00 48 8b 85 e8 14 00 00 8b 40 08 c1 e0 18 01 85 e4 14}  //weight: 25, accuracy: High
        $x_5_2 = "Keylogger is up and running..." ascii //weight: 5
        $x_5_3 = "Hook procedure has been installed successfully" ascii //weight: 5
        $x_3_4 = "[WIN KEY]" ascii //weight: 3
        $x_2_5 = "[PRT SC]" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_25_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_25_*) and 2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Keylogger_ARR_2147961378_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.ARR!MTB"
        threat_id = "2147961378"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Stealth Keylogger Started (Fixed Version)" ascii //weight: 10
        $x_7_2 = "BROESERCOOKIE.exe" ascii //weight: 7
        $x_2_3 = "Payload execution phase completed" ascii //weight: 2
        $x_1_4 = "Browser Cookie Stealer" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_BMD_2147962966_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.BMD!MTB"
        threat_id = "2147962966"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "C:\\per_main_25\\MicrosoftMigration\\handycafeInstaller\\brserver\\x64\\Release\\KY.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_AB_2147965229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.AB!MTB"
        threat_id = "2147965229"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Keylogger/1.0" wide //weight: 1
        $x_1_2 = "install keyboard hook!" wide //weight: 1
        $x_1_3 = "install mouse hook!" wide //weight: 1
        $x_1_4 = "Screenshot saved" ascii //weight: 1
        $x_1_5 = "Log data sent successfully" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_AB_2147965229_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.AB!MTB"
        threat_id = "2147965229"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "kenz_mutex" ascii //weight: 1
        $x_1_2 = "C2 thread started." ascii //weight: 1
        $x_1_3 = "Keylogger started." ascii //weight: 1
        $x_1_4 = "netsh advfirewall firewall set rule group=\"remote desktop\" new enable=Yes > nul" ascii //weight: 1
        $x_1_5 = "Check failed: VMware Tools registry key found." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LRD_2147967097_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LRD!MTB"
        threat_id = "2147967097"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 70 72 61 6c 50 f3 0f 7f 4d 60 c7 45 74 72 6f 63 65 c7 45 78 73 73 6f 72 66 c7 45 7c 5c 30 c7 44 24 30 04 00 00 00 c7 44 24 34 04 00 00 00}  //weight: 20, accuracy: High
        $x_1_2 = "CreateMutexA" ascii //weight: 1
        $x_2_3 = "DuplicateTokenEx" ascii //weight: 2
        $x_3_4 = "CreateProcessAsUserA" ascii //weight: 3
        $x_4_5 = "checkip.amazonaws" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_20_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Keylogger_LR_2147968428_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LR!MTB"
        threat_id = "2147968428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 8b c2 41 8b d0 0f 1f 44 00 00 80 00 02 48 8d 40 01 48 83 ea 01}  //weight: 20, accuracy: High
        $x_10_2 = {49 ff c0 66 46 39 2c 40 75 ?? 45 03 c0 4c 8b cf 45 85 c0 74 ?? 48 8d 45 e0 41 8b d0 0f 1f 40 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LR_2147968428_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LR!MTB"
        threat_id = "2147968428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {b8 93 24 49 92 41 f7 e8 41 03 d0 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 38 41 0f b6 c0 2a c1 04 33 41 30 01 41 ff c0 4d 8d 49 01 41 83 f8 26}  //weight: 20, accuracy: High
        $x_10_2 = {48 2b cf 48 c1 f9 03 48 63 86 00 02 00 00 48 ff c0 33 d2 48 f7 f1 89 96 00 02 00 00 48 63 c2 48 8b 3c c7 33 d2 41 b8 00 01 00 00 48 8d 4d d0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LR_2147968428_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LR!MTB"
        threat_id = "2147968428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "43"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b c2 83 e0 03 0f b6 44 05 d7 30 04 11 48 ff c2 48 8b 45 e7 48 8b 4d df 48 2b c1 48 3b d0}  //weight: 20, accuracy: High
        $x_1_2 = "history.txt" ascii //weight: 1
        $x_2_3 = "download_history.txt" ascii //weight: 2
        $x_3_4 = "cookies.json" ascii //weight: 3
        $x_4_5 = "passwords.txt" ascii //weight: 4
        $x_6_6 = "infected" ascii //weight: 6
        $x_7_7 = "keylogger" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LR_2147968428_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LR!MTB"
        threat_id = "2147968428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "logs/%Y-%m-%d__%H-%M-%S.log" ascii //weight: 1
        $x_2_2 = "password[:\\s]+(\\S+)" ascii //weight: 2
        $x_3_3 = "] **SSN DETECTED**:" ascii //weight: 3
        $x_4_4 = "] **CREDIT CARD DETECTED**:" ascii //weight: 4
        $x_5_5 = "] **PASSWORD CAPTURED**:" ascii //weight: 5
        $x_6_6 = "%Y-%m-%dT%X" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LR_2147968428_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LR!MTB"
        threat_id = "2147968428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Failed to install hook!" ascii //weight: 1
        $x_2_2 = "%Y-%m-%d__%H-%M-%S.log" ascii //weight: 2
        $x_3_3 = "D:\\log\\%s" ascii //weight: 3
        $x_4_4 = "Logging output to" ascii //weight: 4
        $x_5_5 = "ConsoleWindowClass" ascii //weight: 5
        $x_6_6 = "System is still booting up. Waiting 10 seconds to check again..." ascii //weight: 6
        $x_7_7 = "KeyboardMonitoring" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LVD_2147972172_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LVD!MTB"
        threat_id = "2147972172"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f bf f0 8b 84 9c ?? ?? ?? ?? 31 f0 0f ba e0 ?? 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Keylogger_LRG_2147973743_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Keylogger.LRG!MTB"
        threat_id = "2147973743"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Keylogger"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "1.pptx.exe" ascii //weight: 1
        $x_2_2 = ">how_\"I am an box" ascii //weight: 2
        $x_3_3 = "cm').innerText = msgprompt= \"P name\" ,\"Harry Potterif (" ascii //weight: 3
        $x_4_4 = "\"confirmvar r = \"Pa )" ascii //weight: 4
        $x_6_5 = "toad.how Alert\">C\"> <spancm\"></spanPpfile\"pic\" accept/*,.js,.css,*'fo'," ascii //weight: 6
        $x_7_6 = "<requestedExecutionLevel level='requireAdministrator' uiAccess='false' />" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

