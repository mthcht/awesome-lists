rule Trojan_Win64_VidarStealer_ABA_2147955945_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.ABA!MTB"
        threat_id = "2147955945"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ff c0 48 63 c8 48 8d 54 24 ?? 48 03 d1 0f b6 0a 41 88 0c 18 44 88 0a 41 0f b6 14 18 49 03 d1 0f b6 ca 0f b6 54 0c ?? 30 17 48 ff c7 49 83 ea}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_ABA_2147955945_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.ABA!MTB"
        threat_id = "2147955945"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff c2 0f b6 d2 44 0f b6 84 14 ?? ?? ?? ?? 44 00 c1 44 0f b6 c9 46 0f b6 94 0c ?? ?? ?? ?? 44 88 94 14 ?? ?? ?? ?? 46 88 84 0c ?? ?? ?? ?? 44 02 84 14 ?? ?? ?? ?? 45 0f b6 c0 46 0f b6 84 04 ?? ?? ?? ?? 45 30 04 04 48 ff c0 49 39 c3}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_RH_2147956212_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.RH!MTB"
        threat_id = "2147956212"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "//telegram.me/k0ddr" ascii //weight: 2
        $x_1_2 = "Chromium Plugins" ascii //weight: 1
        $x_1_3 = "File Grabber Rules" ascii //weight: 1
        $x_1_4 = "Wallet Rules" ascii //weight: 1
        $x_1_5 = "Browser List" ascii //weight: 1
        $x_1_6 = "Firefox Plugins" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_RH_2147956212_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.RH!MTB"
        threat_id = "2147956212"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {50 45 00 00 64 86 04 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 0b 02 0e 2c ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 3c ac}  //weight: 3, accuracy: Low
        $x_2_2 = "Browser List" ascii //weight: 2
        $x_2_3 = "Chromium Plugins" ascii //weight: 2
        $x_2_4 = "Firefox Plugins" ascii //weight: 2
        $x_2_5 = "Wallet Rules" ascii //weight: 2
        $x_2_6 = "File Grabber Rules" ascii //weight: 2
        $x_1_7 = "Loader Tasks" ascii //weight: 1
        $x_1_8 = "\\ProgramData\\" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_ARAX_2147956832_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.ARAX!MTB"
        threat_id = "2147956832"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "fuck_wacatac" ascii //weight: 2
        $x_2_2 = "--remote-debugging-port=9223 --profile-directory=\"Default\"" ascii //weight: 2
        $x_2_3 = "passwords.txt" ascii //weight: 2
        $x_2_4 = "_formhistory.db" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_AMB_2147957083_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.AMB!MTB"
        threat_id = "2147957083"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 ff c1 49 63 c9 42 8a 04 19 43 88 04 1a 42 88 1c 19 43 0f b6 0c 1a 48 03 cb 0f b6 c1 42 8a 0c 18 30 0f 48 ff c7 49 83 e8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_AD_2147957457_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.AD!MTB"
        threat_id = "2147957457"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 89 54 24 08 48 c1 c8 13 49 33 c8 48 89 44 24 18 33 c0 48 89 1c 24 48 89 4c 24 10 8d 0c c5 ?? ?? ?? ?? 4d 8b c1 49 d3 e8 ff c0 44 32 04 32 44 88 44 14 20 48 ff c2 48 83 fa}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_KK_2147959872_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.KK!MTB"
        threat_id = "2147959872"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_9_1 = "Browser List" ascii //weight: 9
        $x_8_2 = "Chromium Plugins" ascii //weight: 8
        $x_7_3 = "Firefox Plugins" ascii //weight: 7
        $x_6_4 = "Wallet Rules" ascii //weight: 6
        $x_5_5 = "File Grabber Rules" ascii //weight: 5
        $x_4_6 = "Loader Tasks" ascii //weight: 4
        $x_3_7 = "chrome" ascii //weight: 3
        $x_2_8 = "firefox" ascii //weight: 2
        $x_1_9 = "opera" ascii //weight: 1
        $x_5_10 = {48 ff c0 88 17 83 e9 01 8a 10 48 8d 7f 01}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_RHA_2147960508_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.RHA!MTB"
        threat_id = "2147960508"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {50 45 00 00 64 86 03 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 0b 02 0e 2c ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 40 a0 0c}  //weight: 1, accuracy: Low
        $x_2_2 = "\\ProgramData\\" ascii //weight: 2
        $x_2_3 = "\\Network\\Cookies" ascii //weight: 2
        $x_2_4 = "firefox" ascii //weight: 2
        $x_2_5 = "chrome.dll" ascii //weight: 2
        $x_2_6 = "\\key4.db" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_RHB_2147961251_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.RHB!MTB"
        threat_id = "2147961251"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {50 45 00 00 64 86 05 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 0b 02 0e 2c}  //weight: 1, accuracy: Low
        $x_2_2 = "\\ProgramData\\" ascii //weight: 2
        $x_2_3 = "Browser List" ascii //weight: 2
        $x_2_4 = "Chromium Plugins" ascii //weight: 2
        $x_2_5 = "Firefox Plugins" ascii //weight: 2
        $x_2_6 = "Wallet Rules" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_Z_2147971942_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.Z!MTB"
        threat_id = "2147971942"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 df 48 29 f3 49 89 f0 48 29 ce 48 c1 fe 3f 4c 21 c6 48 83 fb 03 0f 86 cc 02 00 00 8b 1c 30 81 fb 50 45 00 00 0f 85 eb 01 00 00 83 c2 04 48 63 d2 48 39 d7 0f 86 a3 02 00 00 48 8d 5a 16 48 39 df 0f 8c c7 01 00 00 48 8d 5a 14 66 90 48 39 df 0f 82 7c 02 00 00 48 29 d1 48 89 fe 48 29 d7 48 83 c7 ec 4c 8d 41 ec 49 f7 d8 49 c1 f8 3f 49 21 d8 48 83 ff 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_ARA_2147976234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.ARA!MTB"
        threat_id = "2147976234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8b b4 24 c8 04 00 00 0f b6 3c 06 31 cf 31 f7 40 88 3c 30 48 ff c6 48 39 f3 0f 8f e4 fb ff ff}  //weight: 4, accuracy: High
        $x_1_2 = "Go build ID:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_ULS_2147983796_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.ULS!MTB"
        threat_id = "2147983796"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 27 bb 27 ee 29 c7 45 2b ff cb 34 4e c7 45 2f c3 ac 66 22 c7 45 33 dd 88 0a b5}  //weight: 1, accuracy: High
        $x_1_2 = {c7 44 24 50 b2 47 be 48 c7 44 24 54 9d 06 bd d3 c7 44 24 58 36 8a 3c 55}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_VidarStealer_MKL_2147983873_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.MKL!MTB"
        threat_id = "2147983873"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 33 c1 48 89 45 10 0f 31 48 8b 4d 10 48 c1 e2 20 48 0b c2 48 03 c1 48 89 45 10 48 8b 45 10 e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_XR_2147983953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.XR!MTB"
        threat_id = "2147983953"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 c1 0f b6 4c 24 ?? 33 c1 8b 4c 24 ?? 48 8b 94 24 ?? ?? ?? ?? 88 04 0a 8b 44 24 ?? 48 8b 8c 24 ?? ?? ?? ?? 8a 04 01 88}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_DM_2147984210_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.DM!MTB"
        threat_id = "2147984210"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 4c 95 db 8b 44 95 d7 81 c1 ?? ?? ?? ?? 33 c8 89 4c 95 d7 8b 4c 95 db 8b 44 95 db c1 e0 ?? c1 e9 ?? 0b c8 89 4c 95 db 49 03 d6 49 3b d2 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_SB_2147984227_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.SB!MTB"
        threat_id = "2147984227"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b ca 83 f1 0c 88 4c 15 67 ff c2 83 fa 05 7c f0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_JS_2147984439_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.JS!MTB"
        threat_id = "2147984439"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 03 41 31 c8 4c 8d 0c 9b 45 31 c8 44 88 04 18 48 ff c3 48 39 da 7f e5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VidarStealer_HR_2147984602_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VidarStealer.HR!MTB"
        threat_id = "2147984602"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VidarStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 89 d0 48 f7 eb 48 01 da 48 c1 fa 06 49 89 d9 48 c1 fb 3f 48 29 da 48 6b d2 61 4c 89 cb 49 29 d1 41 31 f1 48 89 fa 48 c1 e7 05 48 29 d7 44 31 cf 41 88 3c 10 48 89 d7 e9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

