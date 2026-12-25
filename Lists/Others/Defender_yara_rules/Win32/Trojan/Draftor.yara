rule Trojan_Win32_Draftor_GVA_2147976397_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.GVA!MTB"
        threat_id = "2147976397"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 10 8b 45 f0 83 e0 3f 0f b6 80 [0-4] 31 c2 8b 45 f0 05 [0-4] 88 10 83 45 f0 01 a1 [0-4] 39 45 f0 0f 82}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_A_2147977532_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.A!MTB"
        threat_id = "2147977532"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {89 c2 83 e2 ?? 8a 92 ?? ?? ?? ?? 30 14 03 40 3d ?? ?? 00 00 75}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 34 0b 8a 14 03 88 14 0b 89 f2 41 88 14 03 48 39 c1 72}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_A_2147977532_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.A!MTB"
        threat_id = "2147977532"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {c1 e1 08 81 e2 38 73 c8 9e 83 e6 c7 81 f1 38 73 c8 9e 09 f2 31 d1}  //weight: 6, accuracy: High
        $x_4_2 = {c7 44 24 14 00 00 00 00 8a 54 24 1b b8 7a e9 ec 05 b9 3c aa 53 78 f6 c2 01 0f 45 c1 89 44 24 10}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_KK_2147978619_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.KK!MTB"
        threat_id = "2147978619"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8d 0c 41 42 83 c1 02 46 03 d0 66 83 39 00}  //weight: 20, accuracy: High
        $x_10_2 = {69 d2 0d 66 19 00 81 c2 5f f3 6e 3c 8d 7c 01 08 8b da c1 eb 18 0f b6 db 30 1f 40 3b f0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_KK_2147978619_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.KK!MTB"
        threat_id = "2147978619"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {83 c2 01 83 c5 01 0f b6 d2 0f b6 04 14 8d 0c 38 0f b6 f9 0f b6 0c 3c 88 0c 14 88 04 3c 02 04 14 0f b6 c0 0f b6 04 04 30 45 ff 39 f5}  //weight: 20, accuracy: High
        $x_10_2 = {89 c1 0f b6 1c 04 83 e1 0f 0f b6 91 64 51 84 67 01 da 8d 0c 3a 0f b6 f9 0f b6 0c 3c 88 0c 04 83 c0 01 88 1c 3c 3d 00 01 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_KK_2147978619_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.KK!MTB"
        threat_id = "2147978619"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "DRY beacon SKIPPED" ascii //weight: 6
        $x_5_2 = "DRY persist SKIPPED" ascii //weight: 5
        $x_4_3 = "/zq_ep.zq" ascii //weight: 4
        $x_3_4 = "/zq_rep" ascii //weight: 3
        $x_2_5 = "bs_p.exe" ascii //weight: 2
        $x_1_6 = "lrelay_p.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_KK_2147978619_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.KK!MTB"
        threat_id = "2147978619"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "8815368314:AAHcMQo4pbxbT345X0CAGC0f_NgPYtdizD8" ascii //weight: 3
        $x_2_2 = "Global\\WindowsUpdateMutex" ascii //weight: 2
        $x_1_3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_LR_2147978724_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.LR!MTB"
        threat_id = "2147978724"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 0c 8b d0 8b 75 10 83 e0 3f 8b 5d 18 6b c8 38 c1 fa 06 89 75 9c 89 5d c4 89 55 bc 8b 04 95 80 12 43 00 89 4d b4}  //weight: 20, accuracy: High
        $x_10_2 = {80 38 00 74 07 41 40 83 f9 05 7c f4 8b 7d b0 2b fa 89 4d cc 85 c9 0f 8e a6 00 ?? ?? 8b 45 ac 0f b6 00 0f be 80 20 08 43 00 40 89 45 c8 2b c1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Draftor_AE_2147981225_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Draftor.AE!MTB"
        threat_id = "2147981225"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Draftor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_14_1 = {0f b6 5c 16 ?? 0f b6 4c 17 ?? 33 cb 8b d9 c1 fb ?? 89 55 ec 8b c2 83 e0}  //weight: 14, accuracy: Low
        $x_6_2 = {8b da c1 eb ?? 0f b6 db 30 1f 40 3b f0 7f}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

