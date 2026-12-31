rule Trojan_Win64_Cerbu_AMS_2147851297_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AMS!MTB"
        threat_id = "2147851297"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f 1f 80 00 00 00 00 0f b6 14 0b 48 8d 49 01 80 f2 71 41 ff c0 88 51 ff 48 8b 54 24 70 49 63 c0 48 3b c2}  //weight: 1, accuracy: High
        $x_1_2 = {48 89 44 24 28 33 d2 88 44 24 40 89 44 24 20 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_NC_2147901579_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.NC!MTB"
        threat_id = "2147901579"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 44 24 54 ff c0 89 44 24 54 83 7c 24 54 10 7d 1e 48 63 44 24 54 48 8d 0d ?? ?? 01 00 48 63 54 24 54 0f b6 04 01 88 84 14 a8 00 00 00 eb d1}  //weight: 2, accuracy: Low
        $x_2_2 = {c7 44 24 30 00 00 00 00 c7 44 24 28 10 00 00 00 48 8d 05 ?? ?? 01 00 48 89 44 24 20 45 33 c9 45 33 c0 48 8d 54 24 70 48 8b 4c 24 60}  //weight: 2, accuracy: Low
        $x_1_3 = {e9 80 02 00 00 c7 44 24 20 00 00 00 00 41 b9 20 00 00 00 4c 8d 05 ?? ?? 01 00 48 8d 15 ?? ?? 01 00 48 8b 4c 24 60}  //weight: 1, accuracy: Low
        $x_2_4 = "payload" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Cerbu_A_2147925122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.A!MTB"
        threat_id = "2147925122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 c1 45 88 1c ?? 48 83 c0 01 44 89 da 48 f7 d1 4c 01 c1 83 e1 ?? 4c 39 c0 73}  //weight: 20, accuracy: Low
        $x_30_2 = {0f b6 00 0f b6 c0 31 45 fc 8b 45 fc 69 c0 ?? ?? ?? ?? 89 45 fc 48 83 45 f0 ?? 48 8b 45 f0 48 83 c0 ?? 48 83 f8 ?? 76}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_A_2147925122_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.A!MTB"
        threat_id = "2147925122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 8d 95 d0 01 00 00 33 c9 ff 15 ?? ?? ?? ?? 45 33 c9 89 74 24 28 4c 8d 85 d0 01 00 00 48 89 74 24 20 48 8d 15 ?? ?? ?? ?? 33 c9 ff 15}  //weight: 15, accuracy: Low
        $x_10_2 = {c7 44 24 60 ?? ?? ?? ?? 4c 8d 4c 24 70 8b 44 24 60 45 33 ff ba ?? ?? ?? ?? 44 89 7c 24 70 41 b8 40 00 00 00 49 8b ce ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_A_2147925122_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.A!MTB"
        threat_id = "2147925122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 44 0c 50 34 ?? 88 44 0c 78 48 ff c1 48 83 f9 0c}  //weight: 20, accuracy: Low
        $x_15_2 = {49 63 c2 48 8b ce c7 44 24 50 ?? ?? ?? ?? c7 44 24 54 ?? ?? ?? ?? c7 44 24 58 ?? ?? ?? ?? 40 88 74 05 98}  //weight: 15, accuracy: Low
        $x_3_3 = "CopyFileA(selfDll)" ascii //weight: 3
        $x_2_4 = "CopyFileA(hostExe)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_GTT_2147926640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.GTT!MTB"
        threat_id = "2147926640"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 f0 13 20 b3 ?? ff 00 18 a5 ?? ?? ?? ?? 48 08 ed 89 ba ?? ?? ?? ?? f7 e3 01 00 00 00 51 32 d6}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AB_2147951435_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AB!MTB"
        threat_id = "2147951435"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f b7 47 06 ff c6 48 83 c3 28 3b f0 0f 85 51 ff ff ff 0f b7 c8 41 0f b7 5f 14 45 33 f6 48 83 c3 18 49 03 df 66 85 c9 0f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AB_2147951435_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AB!MTB"
        threat_id = "2147951435"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Kill all browser processes before extraction" ascii //weight: 1
        $x_1_2 = "--kill" ascii //weight: 1
        $x_1_3 = "[+] Payload connected" ascii //weight: 1
        $x_1_4 = "[+] Payload decrypted" ascii //weight: 1
        $x_1_5 = "Deriving runtime decryption keys..." ascii //weight: 1
        $x_1_6 = "AvastBrowser.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHB_2147952331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHB!MTB"
        threat_id = "2147952331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {46 0f b6 1c 12 45 31 d8 45 88 04 19 48 ff c3 4c 89 c8 4c 89 d2 48 39 d9 7e ?? 44 0f b6 04 1f 48 85 f6 74 ?? 49 89 c1 48 89 d8 49 89 d2 48 99 48 f7 fe 48 39 d6 77}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8b 8c 24 40 02 00 00 48 8d 51 ff 48 d1 e2 66 89 10 48 89 ca 48 d1 e1 66 89 48 02 48 85 d2 0f}  //weight: 20, accuracy: High
        $x_10_3 = "main.deobfuscateShellcode" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_BAA_2147952678_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.BAA!MTB"
        threat_id = "2147952678"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {50 45 00 00 64 86 0c 00 56 ed 80 63 00 00 00 00 00 00 00 00 f0 00 22 00 0b 02 0c 00 00 84 0a 00 00 14 05}  //weight: 10, accuracy: High
        $x_10_2 = {85 82 0a 00 00 10 00 00 53 99 05 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60}  //weight: 10, accuracy: High
        $x_10_3 = {20 20 20 20 20 20 20 20 08 18 03 00 00 a0 0a 00 00 d2 00 00 00 9e 05 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_MK_2147954246_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.MK!MTB"
        threat_id = "2147954246"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {41 ff c9 41 b8 ?? ?? ?? ?? 4a 8d 04 8f 42 8b 0c 10 42 0f b6 04 11 48 8d 51 01 49 03 d2 84 c0}  //weight: 15, accuracy: Low
        $x_10_2 = {0f be ca 0f b6 10 48 8d 40 01 41 33 c8 44 69 c1 43 01 00 00 84 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_MK_2147954246_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.MK!MTB"
        threat_id = "2147954246"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 63 49 3c 41 0f b7 d5 49 03 c9 44 0f b7 41 14 44 0f b7 51 06 4c 03 c1 66 45 3b ea}  //weight: 20, accuracy: High
        $x_15_2 = {48 8d 4d 98 c7 45 a0 64 6c 6c 00 c7 45 98 6d 73 77 73 c7 45 9c 6f 63 6b 2e}  //weight: 15, accuracy: High
        $x_3_3 = "ClearDesktopMonitorHook" ascii //weight: 3
        $x_2_4 = "SetDesktopMonitorHook" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_MKA_2147955285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.MKA!MTB"
        threat_id = "2147955285"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {40 00 00 e0 2e 70 64 61 74 61 00 49 00 e0 05}  //weight: 20, accuracy: High
        $x_15_2 = {c0 d0 00 80 05 00 00 20 ?? ?? 01 90 d3 05}  //weight: 15, accuracy: Low
        $x_3_3 = {c0 2e 69 64 61 74 61 20 20 00 10 00 00 00 d0 d0}  //weight: 3, accuracy: High
        $x_2_4 = {40 00 00 e0 2e 72 73 72 63 00 00 00 80 05}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHC_2147955764_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHC!MTB"
        threat_id = "2147955764"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "STEALER STARTED" ascii //weight: 5
        $x_10_2 = "Hostile environment detected - exiting silently" ascii //weight: 10
        $x_20_3 = "All extraction tasks finished successfully" ascii //weight: 20
        $x_30_4 = "Credit Cards (all profiles):" ascii //weight: 30
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AYA_2147958369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AYA!MTB"
        threat_id = "2147958369"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "pastepload.com" ascii //weight: 5
        $x_2_2 = "Loader.pdb" ascii //weight: 2
        $x_1_3 = "cmd.exe /C icacls \"%SystemRoot%\\System32\\reagentc.exe\" /deny Everyone:RX" ascii //weight: 1
        $x_1_4 = "powershell -Command \"Add-MpPreference -ExclusionProcess 'powershell.exe'" ascii //weight: 1
        $x_1_5 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_SX_2147958429_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.SX!MTB"
        threat_id = "2147958429"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "37"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {80 e1 1f 8b c2 80 c1 41 ff c2 88 8c 05 ?? ?? ?? ?? 81 fa ff 01 00 00 73}  //weight: 20, accuracy: Low
        $x_10_2 = {6b db 1f 8d 52 ?? 0f be c1 0f b6 8c 15 e8 ?? ?? ?? ?? d8 84 c9 75 e9}  //weight: 10, accuracy: Low
        $x_5_3 = "schtasks /Create /SC ONLOGON /TN \"%s\" /TR \"%s\" /F /RL HIGHEST" ascii //weight: 5
        $x_1_4 = "chrome" ascii //weight: 1
        $x_1_5 = "VMware" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHD_2147958666_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHD!MTB"
        threat_id = "2147958666"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {44 0f b7 7e ?? 0f b7 09 49 83 c7 ?? 4c 03 fe 8b 76 ?? 4c 03 f9 4a 8d 04 3e}  //weight: 20, accuracy: Low
        $x_30_2 = "Installing update 1 of 1..." ascii //weight: 30
        $x_10_3 = "%s_%04X.exe" ascii //weight: 10
        $x_40_4 = "schtasks /Create /SC ONLOGON /TN \"%s\" /TR \"%s\" /F /RL HIGHEST" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_20_*))) or
            ((1 of ($x_40_*) and 1 of ($x_10_*))) or
            ((1 of ($x_40_*) and 1 of ($x_20_*))) or
            ((1 of ($x_40_*) and 1 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Cerbu_ND_2147960331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.ND!MTB"
        threat_id = "2147960331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 0f 57 ff 4c 8b 35 b0 3c 78 00 65 4d 8b 36 4d 8b 36 31 c0 48 c7 00 00 00 00 00 48 83 c4}  //weight: 2, accuracy: High
        $x_1_2 = {48 89 11 49 89 d6 48 8b 62 38 48 89 fa 48 8b 3f ff d7 48 8b 0d d0 9e 74 00 65 48 8b 09 48 8b 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHE_2147960428_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHE!MTB"
        threat_id = "2147960428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b c1 48 c1 e8 ?? 48 33 c1 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 0f af c8 48 03 ca 48 89 8c d4 b8 02 00 00 49 03 d5 48 3b d7 72}  //weight: 30, accuracy: Low
        $x_20_2 = "Global\\SystemInfoMutex" ascii //weight: 20
        $x_10_3 = "BraveSoftware\\Brave-Browser\\User Data" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_SXA_2147964317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.SXA!MTB"
        threat_id = "2147964317"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {74 75 70 00 f3 0f 7f 75 ?? c7 45 ?? 2d 20 53 74 66 c7 45 ?? 61 72 c6 45 d1}  //weight: 20, accuracy: Low
        $x_10_2 = {6c 79 21 00 48 8d 4d ?? c7 45 ?? 73 75 63 63 f3 0f 7f 45 ?? c7 45 ?? 65 73 73 66 66 c7 45 ?? 75 6c c6 45 f5}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_SXB_2147964787_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.SXB!MTB"
        threat_id = "2147964787"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {b9 2c 01 00 00 ff 15 ?? ?? ?? ?? 48 8d 53 e8 83 c8 ff f0 0f c1 42 10 ff c8 85 c0 7f}  //weight: 20, accuracy: Low
        $x_10_2 = {41 0f b7 00 49 83 c0 02 66 83 f8 61 72 ?? 41 ba e0 ff 00 00 66 41 03 c2 69 c9 01 01 00 00 0f b7 c0 03 c8 49 ff c9 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHF_2147966358_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHF!MTB"
        threat_id = "2147966358"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "--- CRYPTO WALLETS ---" ascii //weight: 10
        $x_20_2 = "[%02d:%02d:%02d] [FORENSIC]   Extracting Steam tokens from LevelDB..." ascii //weight: 20
        $x_30_3 = "[%02d:%02d:%02d] [FORENSIC]   VSS snapshot deleted" ascii //weight: 30
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_SLWZ_2147966568_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.SLWZ!MTB"
        threat_id = "2147966568"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "--window-position=0,0 --no-sandbox --allow-no-sandbox-job --disable-gpu" ascii //weight: 2
        $x_2_2 = "Shellcode running (timeout, still active)" ascii //weight: 2
        $x_2_3 = "OK: Shellcode injected (CreateRemoteThread)" ascii //weight: 2
        $x_2_4 = "OK: PE injected and executed" ascii //weight: 2
        $x_2_5 = "cmd.exe /C \"netsh advfirewall firewall set rule name=\"\"%s\"\" %s\"" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_PGCE_2147967112_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.PGCE!MTB"
        threat_id = "2147967112"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {88 04 19 8d 42 02 8b c8 83 e0 07 42 0f b6 84 00 ?? ?? ?? ?? 42 32 84 01 ?? ?? ?? ?? 88 04 19 8d 42 03 8b c8 83 c2 ?? 83 e0 ?? 42 0f b6 84 00 ?? ?? ?? ?? 42 32 84 01 ?? ?? ?? ?? 88 04 19 81 fa ?? ?? ?? ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHG_2147967841_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHG!MTB"
        threat_id = "2147967841"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "EchoStrike/modules/integration.xorEncrypt" ascii //weight: 40
        $x_30_2 = "EchoStrike/modules/utils.RunCommandInBackground" ascii //weight: 30
        $x_20_3 = "EchoStrike/modules/utils.SetupScheduledTask" ascii //weight: 20
        $x_10_4 = "EchoStrike/modules/network.simulateWorkload" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHH_2147967843_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHH!MTB"
        threat_id = "2147967843"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 0c 10 80 f1 ?? 88 0c 03 48 ff c0 48 3d ?? ?? ?? ?? 75}  //weight: 20, accuracy: Low
        $x_30_2 = {f3 0f 7f 44 03 ?? f3 0f 6f 44 10 ?? 0f 57 c1 f3 0f 7f 44 03 ?? 48 83 c0 ?? 48 3d ?? ?? ?? ?? 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHA_2147967926_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHA!MTB"
        threat_id = "2147967926"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "Cookies folder placeholder" ascii //weight: 50
        $x_40_2 = "koffi_testeisolado_get_base" ascii //weight: 40
        $x_30_3 = "koffi_extract_chromium" ascii //weight: 30
        $x_20_4 = "Iridium\\User Data" ascii //weight: 20
        $x_10_5 = "CentBrowser\\User Data" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHI_2147968186_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHI!MTB"
        threat_id = "2147968186"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Simulate real keyboard typing" ascii //weight: 30
        $x_20_2 = "Update the bot to a new version" ascii //weight: 20
        $x_10_3 = "Steal saved browser/Discord tokens" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHJ_2147968552_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHJ!MTB"
        threat_id = "2147968552"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 45 f4 f7 d0 23 45 fc 83 e0 ?? 89 45 ec 8b 45 fc f7 d0 23 45 f4 83 e0 ?? 89 45 e8}  //weight: 30, accuracy: Low
        $x_20_2 = "{\"%s\":\"%s\",\"%s\":\"%s\",\"%s\":true}" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHK_2147969191_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHK!MTB"
        threat_id = "2147969191"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "src\\wallet\\browser_extensions.rs" ascii //weight: 40
        $x_30_2 = "src\\proc\\browser\\bloader.rs" ascii //weight: 30
        $x_20_3 = "src\\docs\\system_docs.rs" ascii //weight: 20
        $x_10_4 = "src\\fingerprint.rs" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AHL_2147970006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHL!MTB"
        threat_id = "2147970006"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "src\\proc\\browser\\bloader.rs" ascii //weight: 30
        $x_20_2 = "src\\wallet\\browser_extensions.rs" ascii //weight: 20
        $x_10_3 = "src\\docs\\crypto_keys.rs" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_ARR_2147970581_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.ARR!MTB"
        threat_id = "2147970581"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 8b c2 83 e0 07 0f b6 8c 05 ?? ?? ?? ?? 48 8d 44 24 50 48 83 7c 24 68 0f 48 0f 47 44 24 50 30 0c 10 48 ff c2 48 3b 54 24 60}  //weight: 11, accuracy: Low
        $x_9_2 = {48 8d 45 b0 49 83 ff ?? 48 0f 47 c6 0f b6 0c 10 41 32 8e ?? ?? ?? ?? 48 8d 45 e0}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_ARR_2147970581_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.ARR!MTB"
        threat_id = "2147970581"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_11_1 = "[*] Starting Keylogger" ascii //weight: 11
        $x_6_2 = ">>> ApiHammering Delayed Execution For : %d" ascii //weight: 6
        $x_4_3 = "] GetTempPathW Failed With Error : %d" ascii //weight: 4
        $x_5_4 = "[i] Written %d Bytes of %d" ascii //weight: 5
        $x_9_5 = "KeyloggerRemoteRawInput.exe" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_11_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_11_*) and 1 of ($x_9_*) and 1 of ($x_5_*))) or
            ((1 of ($x_11_*) and 1 of ($x_9_*) and 1 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Cerbu_AHM_2147973722_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AHM!MTB"
        threat_id = "2147973722"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {6d 61 69 6e 2e 28 2a [0-16] 29 2e 53 65 6e 64 43 6c 69 70 4e 6f 74 69 66 69 63 61 74 69 6f 6e}  //weight: 30, accuracy: Low
        $x_20_2 = {6d 61 69 6e 2e 28 2a [0-16] 29 2e 53 65 6e 64 53 65 65 64 4e 6f 74 69 66 69 63 61 74 69 6f 6e}  //weight: 20, accuracy: Low
        $x_10_3 = {6d 61 69 6e 2e 28 2a [0-16] 29 2e 53 65 6e 64 43 68 65 63 6b 4e 6f 74 69 66 69 63 61 74 69 6f 6e}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AH_2147977200_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AH!MTB"
        threat_id = "2147977200"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "/disable_task_manager" ascii //weight: 50
        $x_40_2 = "/kill_critical" ascii //weight: 40
        $x_30_3 = "/corrupt_registry" ascii //weight: 30
        $x_20_4 = "/boot_bsod" ascii //weight: 20
        $x_10_5 = "/overwrite_user_data" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_C_2147977803_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.C!MTB"
        threat_id = "2147977803"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 44 24 50 69 c8 ?? ?? ?? ?? 8b 44 24 50 81 c1 ?? ?? ?? ?? 33 c1 89 44 24 50 48 83 ea 01 75 6c 6f}  //weight: 30, accuracy: Low
        $x_20_2 = {66 41 89 10 48 8d 40 02 0f b7 ?? ?? ?? ?? 00 00 4d 8d 40 ?? ff c1 66 85 d2 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_B_2147978152_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.B!MTB"
        threat_id = "2147978152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 ba 2c 19 e7 93 de ef 7a cd 4c 29 f2 49 89 d5 41 bb 10 00 00 00 49 3b c5 b9 04 00 00 00 44 0f 44 d9 4b 63 0c 23 49 03 cf}  //weight: 15, accuracy: High
        $x_10_2 = {f0 48 0f c1 07 41 8d 8e d4 e6 18 6c 31 d2 89 c9 48 39 c8 0f 94 c2 49 63 44 d4 1c 49 03 c7}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_B_2147978152_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.B!MTB"
        threat_id = "2147978152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Send payment via PIX to continue." ascii //weight: 30
        $x_20_2 = "{\"type\":\"device-list\",\"webcams\":" ascii //weight: 20
        $x_10_3 = "mirai_c2_trace.txt" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_B_2147978152_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.B!MTB"
        threat_id = "2147978152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "103"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "main.StealTrustedInstallerToken" ascii //weight: 20
        $x_18_2 = "main.DumpLSASSNTAPI" ascii //weight: 18
        $x_15_3 = "main.PassTheHash" ascii //weight: 15
        $x_15_4 = "main.SilentKillEDR" ascii //weight: 15
        $x_12_5 = "main.RegisterFakeAMSIProvider" ascii //weight: 12
        $x_10_6 = "main.StartHVNC" ascii //weight: 10
        $x_8_7 = "main.StartKeylogger" ascii //weight: 8
        $x_5_8 = "main.StartReverseProxy" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_D_2147980295_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.D!MTB"
        threat_id = "2147980295"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4c 8b 06 49 01 d0 48 83 c2 ?? 41 30 18 83 c3 ?? 48 3b 56 08 72}  //weight: 30, accuracy: Low
        $x_20_2 = "installer: implant staged" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_E_2147980610_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.E!MTB"
        threat_id = "2147980610"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {89 f0 48 6b c0 ?? 48 03 44 24 48 4c 01 e8 8b 48 ?? 44 8b 60 ?? 8b 38 89 c8 44 09 e0 75}  //weight: 30, accuracy: Low
        $x_20_2 = {41 89 d0 44 03 40 ?? 47 8a 14 04 41 89 d0 44 03 40 ?? ff c2 47 88 54 05 00 3b 50 ?? 72}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AA_2147980879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AA!MTB"
        threat_id = "2147980879"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {44 8b c8 41 c1 e9 ?? 44 33 c8 41 8b c2 48 c1 e0 ?? 4c 03 c0 41 8b c1 f7 f1 41 0f 10 08 48 63 c2 33 d2 48 03 c0}  //weight: 10, accuracy: Low
        $x_6_2 = "Local\\ArvionAgentSingle" ascii //weight: 6
        $x_4_3 = "/speechrt %lu" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_BA_2147981369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.BA!MTB"
        threat_id = "2147981369"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8d 6c 24 a9 48 81 ec a0 00 00 00 33 d2 8b ca 83 f1 2c 88 4c 15 df ff c2 83 fa 11 7c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_BN_2147984910_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.BN!MTB"
        threat_id = "2147984910"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_2 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_2_3 = {c9 0f 92 c1 30 d1 48 0f 45 f3 41 3b c1 0f 92 c0 30 d0 48 0f 45}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Cerbu_AR_2147985728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Cerbu.AR!MTB"
        threat_id = "2147985728"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Cerbu"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {41 0f b6 c6 6b c8 ?? 80 c1 ?? 66 83 c1 ?? 66 41 23 ca 66 41 33 0c 11 66 89 0a 49 ff c6 48 8d 52}  //weight: 11, accuracy: Low
        $x_9_2 = {0f b6 c8 4d 8d 40 ?? 6b d1 0b 48 ff c0 80 c2 ?? 66 83 ea 28 66 41 23 d2 66 43 33 54 01 fe 66 41 89 50 fe 48 83 f8}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

