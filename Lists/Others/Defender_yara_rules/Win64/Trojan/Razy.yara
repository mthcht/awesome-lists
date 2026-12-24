rule Trojan_Win64_Razy_RB_2147844061_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.RB!MTB"
        threat_id = "2147844061"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 63 44 24 40 48 3d 00 06 03 00 73 26 48 63 44 24 40 48 8d 0d ?? ?? 00 00 0f b6 04 01 35 ad 00 00 00 48 63 4c 24 40 48 8d 15 ?? ?? 00 00 88 04 0a eb c3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_NR_2147849145_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.NR!MTB"
        threat_id = "2147849145"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 81 ee 04 00 00 00 41 81 f2 ?? ?? ?? ?? 66 41 81 c2 ?? ?? 44 8b 16 45 33 d3 e9 ?? ?? ?? ?? 4c 8b 0f 66 d3 f2 48 81 c7 ?? ?? ?? ?? 40 c0 ed 1e}  //weight: 5, accuracy: Low
        $x_1_2 = "JNZNIzGYB" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_AVE_2147943969_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.AVE!MTB"
        threat_id = "2147943969"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f b7 01 41 8b 08 8b 14 86 49 03 cb 33 c0 8a 19 49 03 d3 84 db 74 24 c1 c0 03 48 ff c1 89 44 24 10 30 5c 24 10 8a 19 84 db}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_LMA_2147961626_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.LMA!MTB"
        threat_id = "2147961626"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "153"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[DEBUG] Current:" ascii //weight: 1
        $x_2_2 = "[DEBUG] Download URL:" ascii //weight: 2
        $x_3_3 = "[DEBUG] Downloading to:" ascii //weight: 3
        $x_4_4 = "downloadUrl" ascii //weight: 4
        $x_5_5 = "[ERROR] File too small, probably not valid" ascii //weight: 5
        $x_6_6 = "[ERROR] Failed to create new file" ascii //weight: 6
        $x_7_7 = "[SUCCESS] Downloaded" ascii //weight: 7
        $x_8_8 = "[DEBUG] Deleting old backup..." ascii //weight: 8
        $x_9_9 = "[DEBUG] Renaming current to .old..." ascii //weight: 9
        $x_10_10 = "[ERROR] Failed to rename current file" ascii //weight: 10
        $x_11_11 = "[DEBUG] Moving new file to current..." ascii //weight: 11
        $x_12_12 = "[ERROR] Failed to move new file" ascii //weight: 12
        $x_13_13 = "[DEBUG] Launching new process..." ascii //weight: 13
        $x_14_14 = "c timeout 3 >nul" ascii //weight: 14
        $x_15_15 = "AUTHENTICATION_SUCCESSFUL" ascii //weight: 15
        $x_16_16 = "[SUCCESS] New process started" ascii //weight: 16
        $x_17_17 = "[ERROR] Failed to launch new process" ascii //weight: 17
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_KK_2147968289_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.KK!MTB"
        threat_id = "2147968289"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 44 24 68 48 89 c1 48 81 c1 01 00 00 00 48 89 4c 24 68 8a 10 48 8b 44 24 78 44 8b 44 24 74 45 89 c1 41 83 c1 01 44 89 4c 24 74 49 63 c8 88 14 08}  //weight: 20, accuracy: High
        $x_10_2 = "--disable-features=RendererCodeIntegrity" ascii //weight: 10
        $x_5_3 = "--load-extension=\"" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_AHB_2147972414_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.AHB!MTB"
        threat_id = "2147972414"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 f7 e3 48 c1 ea ?? 48 8d 04 d2 48 f7 d8 41 0f b6 04 02 30 44 0e ff 41 0f b6 04 39 30 04 0e 49 83 c0 ?? 49 83 c1 ?? 48 83 c1 ?? 49 83 c2 ?? 48 81 f9 ?? ?? 00 00 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_A_2147980491_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.A!MTB"
        threat_id = "2147980491"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4c 24 20 33 c8 8b c1 89 44 24 20 b8 ?? 00 00 00 48 6b c0 ?? 48 8d ?? ?? ?? ?? ?? 0f b6 04 01 8b 4c 24 20}  //weight: 30, accuracy: Low
        $x_20_2 = {89 04 24 8b 44 24 04 c1 e0 ?? 8b 0c 24 33 c8 8b c1 8b 4c 24 08 03 c8 8b c1 89 44 24 08}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_A_2147980491_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.A!MTB"
        threat_id = "2147980491"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4f 8b 14 d1 45 8b 0c 10 44 33 c8 47 89 8c 02 ?? 00 00 00 05 ?? ?? ?? ?? ff c1 49 83 c0 ?? 83 f9 ?? 76}  //weight: 30, accuracy: Low
        $x_20_2 = {4f 8b 04 c2 44 0f b6 14 11 41 30 c2 45 88 94 08 ?? 00 00 00 04 ?? 48 ff c1 83 f9 ?? 76}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_AC_2147981148_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.AC!MTB"
        threat_id = "2147981148"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_12_1 = "cmd /c curl -o %Temp%/qd.exe" ascii //weight: 12
        $x_6_2 = "&& start %Temp%/qd.exe" ascii //weight: 6
        $x_2_3 = "SuJu.txt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_MK_2147981639_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.MK!MTB"
        threat_id = "2147981639"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 0f b6 0c 1a 8b d0 43 0f b6 0c 3b 4d 8d 5b 01 d3 ea 41 03 c1 42 32 94 ?? ?? ?? ?? ?? 41 32 d1 41 88 14 1a 45 8d 52 01 48 83 ef 01}  //weight: 20, accuracy: Low
        $x_15_2 = {45 0f b6 04 1a 41 32 c8 41 03 c0 41 88 0c 1a 41 ff c2 8b c8 c1 e9 10 40 32 cf}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_BA_2147981662_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.BA!MTB"
        threat_id = "2147981662"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 84 24 ?? ?? ?? ?? 8b 00 48 8b 4c 24 ?? 48 03 c8 48 8b c1 8b 4c 24 ?? ba ff 0f 00 00 4c 8b 84 24 ?? ?? ?? ?? 41 0f b7 0c 48 66 23 ca 0f b7 c9 48 03 c1 48 89 84 24 ?? ?? ?? ?? 8b 44 24 ?? 48 8b 8c 24 ?? ?? ?? ?? 0f b7 04 41 66 c1 e8 0c 66 83 e0 0f 66 89 44 24 ?? 0f b7 44 24 ?? 83 f8 0a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_B_2147982628_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.B!MTB"
        threat_id = "2147982628"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 8b de 48 c1 e3 ?? 48 8b 44 24 50 4d 8d 24 1a 35 ?? ?? ?? ?? 8b e8 4c 01 d5 49 8b 42}  //weight: 30, accuracy: Low
        $x_20_2 = {45 89 cd 41 81 c7 ?? ?? 00 00 41 81 f5 ?? ?? ?? ?? 45 0b fd 81 e2 ?? ?? 00 00 41 81 ed 00 ?? ?? ?? 41 09 d5 4c 3b b4 ?? ?? ?? 00 00 49 8b cc}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Razy_B_2147982628_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Razy.B!MTB"
        threat_id = "2147982628"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Razy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "%keylogger is not runningnative keyboard hook" ascii //weight: 40
        $x_30_2 = "keylogger hook install null=" ascii //weight: 30
        $x_20_3 = "#phantom desktop created (no shell:" ascii //weight: 20
        $x_10_4 = "Phantomexplorer.exe&phantom desktop created (explorer pid" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

