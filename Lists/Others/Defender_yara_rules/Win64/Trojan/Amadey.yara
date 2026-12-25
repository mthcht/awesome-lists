rule Trojan_Win64_Amadey_CA_2147838642_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.CA!MTB"
        threat_id = "2147838642"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
        $x_1_2 = "\\Google\\Chrome\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_3 = "\\Opera Software\\Opera Stable\\Login Data" ascii //weight: 1
        $x_1_4 = "PK11SDR_Decrypt" ascii //weight: 1
        $x_1_5 = "\\Mozilla\\Firefox\\Profiles\\" ascii //weight: 1
        $x_1_6 = "\\logins.json" ascii //weight: 1
        $x_1_7 = "Exodus\\exodus.wallet\\" ascii //weight: 1
        $x_1_8 = "electrum_data\\wallets" ascii //weight: 1
        $x_1_9 = "Taskkill /IM ArmoryQt.exe /F" ascii //weight: 1
        $x_1_10 = "Dogecoin\\" ascii //weight: 1
        $x_1_11 = "STEALERDLL.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_CX_2147838966_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.CX!MTB"
        threat_id = "2147838966"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 87 cf 49 89 c7 4c 87 f9 c6 04 10 ?? 80 34 10 ?? 80 2c 10 ?? 80 04 10 ?? 80 2c 10 ?? 48 d1 e1 48 c1 e1 ?? 48 d1 e1 48 ?? ?? ?? ?? ?? ?? 48 03 c8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_CAV_2147843705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.CAV!MTB"
        threat_id = "2147843705"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "D:\\Mktmp\\Amadey\\StealerDLL" ascii //weight: 1
        $x_1_2 = "\\Google\\Chrome\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_3 = "\\Opera Software\\Opera Stable\\Login Data" ascii //weight: 1
        $x_1_4 = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_5 = "\\Chedot\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_6 = "\\CentBrowser\\User Data\\Default\\Login Data" ascii //weight: 1
        $x_1_7 = "encryptedUsername\":" ascii //weight: 1
        $x_1_8 = "encryptedPassword\":" ascii //weight: 1
        $x_1_9 = "Monero\\wallets\\" ascii //weight: 1
        $x_1_10 = "logins.json" ascii //weight: 1
        $x_1_11 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_RDL_2147894701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.RDL!MTB"
        threat_id = "2147894701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\Mozilla\\Firefox\\Profiles\\" ascii //weight: 1
        $x_1_2 = "\\TorBrowser\\Data\\Browser\\profile.default" ascii //weight: 1
        $x_1_3 = "\"encryptedPassword\":\"([^\"]+)\"" ascii //weight: 1
        $x_1_4 = "\\logins.json" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_A_2147902053_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.A!MTB"
        threat_id = "2147902053"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "encryptedUsername" ascii //weight: 2
        $x_2_2 = "encryptedPassword" ascii //weight: 2
        $x_2_3 = "netsh wlan export profile name" ascii //weight: 2
        $x_2_4 = "netsh wlan show profiles" ascii //weight: 2
        $x_2_5 = "hostname" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_B_2147902169_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.B!MTB"
        threat_id = "2147902169"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "password type=\"QString" ascii //weight: 2
        $x_2_2 = "Pass encoding=\"base64" ascii //weight: 2
        $x_2_3 = "netsh wlan export profile name" ascii //weight: 2
        $x_2_4 = "netsh wlan show profiles" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_COP_2147931423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.COP!MTB"
        threat_id = "2147931423"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {e8 a5 f6 ff ff 48 89 05 42 59 00 00 48 8d 15 e3 44 00 00 48 8d 0d ec 44 00 00 e8 8b f6 ff ff 48 89 05 30 59 00 00 48 8d 15 e9 44 00 00 48 8d 0d fa 44 00 00 e8 71 f6 ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AUJ_2147931424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AUJ!MTB"
        threat_id = "2147931424"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {eb 08 0f 94 5d 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_BS_2147935304_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.BS!MTB"
        threat_id = "2147935304"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {4c 0f 47 45 c8 ba 12 27 00 00 48 8b c8 e8 ?? ?? 00 00 4c 8d 05 ?? ?? ff ff ba 2b 4e 00 00 48 8b cb e8 ?? ?? 00 00 4c 8d 45 a8 ba 11 27 00 00 48 8b cb}  //weight: 4, accuracy: Low
        $x_1_2 = {0f b6 c1 2a c2 04 ?? 41 30 01 ff c1 4d 8d 49 01 83 f9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMA_2147947183_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMA!MTB"
        threat_id = "2147947183"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 89 c8 99 41 f7 fb 48 63 d2 8a 44 14 08 42 32 04 09 43 88 04 0a 49 ff c1 45 39 c8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMA_2147947183_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMA!MTB"
        threat_id = "2147947183"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 98 48 01 d0 0f b6 00 32 45 20 89 c1 48 8b 55 28 8b 45 fc 48 98 48 01 d0 88 08 8b 4d fc}  //weight: 2, accuracy: High
        $x_1_2 = {48 98 48 01 d0 88 08 8b 4d fc 48 63 c1 48 69 c0 ?? ?? ?? ?? 48 c1 e8 20 48 89 c2 89 c8 c1 f8 1f 29 c2 89 d0 01 c0 01 d0 29 c1 89 ca 85 d2}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_ADZM_2147948058_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.ADZM!MTB"
        threat_id = "2147948058"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 1b 48 83 7c 24 ?? ?? 48 8d 54 24 ?? 4c 8b c3 48 c7 44 24 ?? ?? ?? ?? ?? 48 0f 47 54 24 ?? 45 33 c9 33 c9 e8 ?? ?? ?? ?? 48 8b 54 24 ?? 8b d8 c1 eb 1f 80 f3 01 48 83 fa 07}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_ADM_2147952325_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.ADM!MTB"
        threat_id = "2147952325"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "xabanak.ru/build.exe" wide //weight: 5
        $x_3_2 = "TEMP\\au.txt" wide //weight: 3
        $x_2_3 = "File Download" wide //weight: 2
        $x_1_4 = "runas" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMD_2147954412_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMD!MTB"
        threat_id = "2147954412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "89.125.188.171" wide //weight: 5
        $x_4_2 = "nah11/file.exe" wide //weight: 4
        $x_3_3 = "Lak2oes" ascii //weight: 3
        $x_2_4 = "IsWow64Process" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMD_2147954412_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMD!MTB"
        threat_id = "2147954412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 f7 e9 48 01 ca 48 d1 fa 48 89 cb 48 c1 f9 3f 48 29 ca 48 85 d2 0f 8e a4 00 00 00 48 8b 44 24 68 48 89 d1 48 89 c6 48}  //weight: 2, accuracy: High
        $x_1_2 = {48 89 44 24 18 48 8b 10 48 8d 59 ff 48 89 1c 24 48 8b 1a ff d3 48 8b 44 24 08 48 89 44 24 10 48 8b 4c 24 18 48 8b 11 48 8b 4c 24 30 48 83 c1 fe}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMD_2147954412_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMD!MTB"
        threat_id = "2147954412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 5c 24 38 41 b8 50 00 00 00 89 5c 24 30 45 33 c9 c7 44 24 28 03 00 00 00 49 8b ce 48 89 5c 24 20 ff 15 ?? ?? ?? ?? 48 8b f0 48 8b 44 24 48 4c 8b c0 48 83 78 18 10 72 03 4c 8b 00 48 89 5c 24 38 48 8d 15 76 c0 08 00 89 5c 24 30 45 33 c9 48 89 5c 24 28 48 8b ce 48 89 5c 24 20}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMD_2147954412_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMD!MTB"
        threat_id = "2147954412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {80 f3 01 0f b6 cb 48 8d 14 c8 48 83 c2 08 4c 8d 0c 8d 04 ?? ?? ?? 48 c7 44 24 30 ?? ?? ?? ?? 48 8b 0e 48 8d 44 24 30 48 89 44 24 20 4c 8d 44 24 28 ff 15 ?? ?? ?? ?? 85 c0 40 0f 95 c7}  //weight: 2, accuracy: Low
        $x_1_2 = {48 85 ff 74 33 48 89 f1 e8 ?? ?? ?? ?? 34 01 4c 8d 44 24 60 48 89 f1 48 89 fa 41 89 c1 e8 ?? ?? ?? ?? 84 c0 74 12 48 8b 4c 24 68}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMD_2147954412_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMD!MTB"
        threat_id = "2147954412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8d 15 c1 7d 07 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8d 15 c1 7d 07 00 48 8b cf 48 89 05 67 8a 07 00 ff 15 ?? ?? ?? ?? 48 8d 15 c2 7d 07 00 48 8b cf 48 89 05 58 8a 07 00 ff 15 ?? ?? ?? ?? 48 8d 15 c3 7d 07 00 48 8b cf 48 89 05 49 8a 07 00 ff 15 ?? ?? ?? ?? 48 8d 15 bc 7d 07 00 48 8b cf 48 89 05 3a 8a 07 00 ff 15 ?? ?? ?? ?? 48 8d 15 bd 7d 07 00 48 8b cf}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMD_2147954412_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMD!MTB"
        threat_id = "2147954412"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8d 9c 24 08 05 00 00 44 0f 11 3b 48 8b 94 24 00 05 00 00 48 89 94 24 08 05 00 00 48 8b 94 24 68 05 00 00 48 89 94 24 10 05 00 00 48 8b 05 63 42 17 00 b9 02 00 00 00 48 89 cf 0f 1f 00 e8 ?? ?? ?? ?? 48 8b 94 24 88 05 00 00 31 f6 87 b2 88 05 00 00 ?? be 01 00 00 00 f0 0f c1 b2 ?? 03 00 00 48 c7 84 24 18 05 ?? ?? ?? ?? ?? ?? 48 8b 94 24 00 05 00 00 48 89 94 24 18 05 00 00 48 8b 05 f2 41 17 00 48 8d 9c 24 18 05 00 00 b9 01 00 00 00 48 89 cf}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_PGAS_2147954633_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PGAS!MTB"
        threat_id = "2147954633"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8f e8 1f a8 68 7d bf f9 bb 6b e9 6a 3b ee c1 7a 63 c1 9f ef c7 03 ea f2 43 89 69 4a e0 7e 5e 0a 5f 7f e8 75 35 ea 52 13 f4 67 2f 28 04 99 06 c6 c9 5e 6d bc 18 a5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_MMX_2147955151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.MMX!MTB"
        threat_id = "2147955151"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b1 aa f3 3b 80 4c 28 8d 08 61 02 58 6b 55 89 11 66 e0 ce ?? 4f ea b9 0f e3 44 81 e2 a2 93 d1 69 71 48 3a 00 51 47 ab 3c ac 19 05 00 53 eb 52 5a}  //weight: 5, accuracy: Low
        $x_5_2 = {56 50 53 e8 01 00 00 00 ?? 58 48 89 c3 48 ff c0 48 2d 00 80 20 00 48 2d 24 2f 0c 10 48 05 1b 2f 0c 10 80 3b cc 75 19 c6 03 00 bb 00 10 00 00 68}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Amadey_GXF_2147955415_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.GXF!MTB"
        threat_id = "2147955415"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 b9 00 30 00 00 41 b8 00 10 00 00 33 d2 48 8b 4c 24 30 ff 15}  //weight: 5, accuracy: High
        $x_5_2 = {48 8b 44 24 38 48 89 44 24 49 48 8b 44 24 58 48 83 c0 0a 48 8b 4c 24 68 48 2b c8 48 8b c1 48 89 44 24 4e 48 c7 44 24 20 00 00 00 00 41 b9 0b 00 00 00 4c 8d 44 24 48 48 8b 54 24 58 48 8b 4c 24 30 ff 15}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_PGAP_2147955445_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PGAP!MTB"
        threat_id = "2147955445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8b c1 4d 8d 5b 01 4d 0f 47 c7 4d 8d 52 01 33 d2 41 ff c1 41 f7 f6 42 0f b6 04 02 41 32 42 ff 41 88 43 ff 41 81 f9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_PGAP_2147955445_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PGAP!MTB"
        threat_id = "2147955445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 63 cf 48 8d 55 ?? 48 03 d1 0f b6 0a 41 88 09 44 88 12 41 0f b6 11 49 03 d2 0f b6 ca 0f b6 54 0d ?? 41 30 10 49 ff c0 49 83 eb ?? 75 9d}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_NR_2147956162_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.NR!MTB"
        threat_id = "2147956162"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {49 89 d1 48 f7 ea 48 d1 fa 4c 8d 14 52 4a 8d 14 52 4c 89 c8 49 29 d1 49 83 f9 02 0f 8f b9 02 00 00}  //weight: 2, accuracy: High
        $x_1_2 = {48 29 ca 88 50 01 bb 02 00 00 00 48 89 d9 0f 1f 44 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_GSS_2147956722_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.GSS!MTB"
        threat_id = "2147956722"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 f2 48 03 15 ?? ?? ?? ?? 89 d8 c1 f8 1f c1 e8 1b 01 c3 83 e3 1f 29 c3 48 63 db 0f b6 04 1f 30 02 48 83 c6 01 48 81 fe 4b 4e 07 00 74}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_Z_2147957088_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.Z"
        threat_id = "2147957088"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b8 20 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 41 b8 20 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 41 b8 06 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 41 b8 20 00 00 00}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b8 44 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 41 b8 5c 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
        $x_1_3 = {41 b8 50 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 41 b8 40 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
        $x_1_4 = "DenyTSConnections" ascii //weight: 1
        $x_1_5 = {00 30 31 2d 2d 45 00}  //weight: 1, accuracy: High
        $x_1_6 = {2d 2d 2d 00 35 31 32 30 00 00 00 00 76 6e 63 2e 65 78 65 00}  //weight: 1, accuracy: High
        $x_1_7 = "netsh advfirewall firewall set rule group=\"Remote Desktop\" new enable=Yes" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (6 of ($x*))
}

rule Trojan_Win64_Amadey_MQQ_2147957271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.MQQ!MTB"
        threat_id = "2147957271"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 d8 83 e0 0f 0f b6 84 04 80 00 00 00 32 04 1e 41 88 04 19 48 83 c3 01 48 39 d9 75 e2}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_Y_2147957969_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.Y"
        threat_id = "2147957969"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {69 6f 73 5f 62 61 73 65 3a 3a 65 6f 66 62 69 74 20 73 65 74 00 00 00 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? (30|2d|39|61|2d|66) (30|2d|39|61|2d|66) 00 00 00 00 00 00 00 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? (30|2d|39|61|2d|66) (30|2d|39|61|2d|66) 00 00 00 00 ?? ?? ?? ?? (30|2d|39|61|2d|66) (30|2d|39|61|2d|66) 00 00 00 00 00 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? (30|2d|39|61|2d|66) (30|2d|39|61|2d|66) 00 00 00 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_ABA_2147958447_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.ABA!MTB"
        threat_id = "2147958447"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 03 c8 0f b6 01 41 88 04 19 44 88 11 41 0f b6 0c 19 49 03 ca 0f b6 c1 0f b6 4c 04 ?? 42 32 0c 07 41 88 08 49 ff c0 49 83 eb 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_PGAD_2147959493_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PGAD!MTB"
        threat_id = "2147959493"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e 00 00 00 00 00 00 3c 4e 6f 6e 65 3e 00 00 01 00 00 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 20 00 2f 00 63 00 [0-15] 2e 00 76 00 62 00 73 00 [0-42] 3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e}  //weight: 5, accuracy: Low
        $x_5_2 = {3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e 00 00 00 00 00 00 3c 4e 6f 6e 65 3e 00 00 01 00 00 00 63 6d 64 2e 65 78 65 20 2f 63 [0-15] 2e 76 62 73 [0-42] 3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e}  //weight: 5, accuracy: Low
        $x_5_3 = {2e 74 65 78 74 00 00 00 80 7b 00 00 00 10 00 00 80 7b 00 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 2e 72 64 61 74 61 00 00 c8 22 00 00 00 90 00 00 c8 22 00 00 00 90 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Amadey_AMTA_2147959537_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMTA!MTB"
        threat_id = "2147959537"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 03 c8 0f b6 01 41 88 04 19 44 88 11 41 0f b6 0c 19 49 03 ca 0f b6 c1 0f b6 4c 04 30 42 32 0c 07 41 88 08 49 ff c0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_SX_2147959699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.SX!MTB"
        threat_id = "2147959699"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f 11 4d b8 0f 11 4d c8 0f 11 4d d8 0f 11 4d e8 0f 11 4d f8 0f 11 4d 08 33 c0 0f 11 45 90 48 89 45 a0 c7 45 88 01 00 00 00 4c 89 7d 80 45 33 c9 4c 8d 44 24 78 48 8d 54 24 68 48 8d 4c 24 60 ff 15}  //weight: 10, accuracy: High
        $x_5_2 = {c7 44 24 40 20 00 cc 00 44 89 6c 24 38 44 89 6c 24 30 4c 89 7c 24 28 8b 8d b0 00 00 00 89 4c 24 20 44 8b 8d b4 00 00 00 45 33 c0 33 d2 48 8b cf}  //weight: 5, accuracy: High
        $x_1_3 = "net localgroup \"Administrators" ascii //weight: 1
        $x_1_4 = "SET Passwordchangeable=FALSE" ascii //weight: 1
        $x_1_5 = "WMIC USERACCOUNT WHERE \"Name = '" ascii //weight: 1
        $x_1_6 = "powershell -Command Expand-Archive -Path '" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_PAHA_2147959938_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PAHA!MTB"
        threat_id = "2147959938"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "%LOCALAPPDATA%\\Google\\Chrome\\User Data" ascii //weight: 2
        $x_2_2 = "Microsoft\\Edge\\User Data" ascii //weight: 2
        $x_1_3 = "net localgroup Administrators" ascii //weight: 1
        $x_2_4 = "Windows Defender exclusions" ascii //weight: 2
        $x_1_5 = "cookies" ascii //weight: 1
        $x_1_6 = "wallets" ascii //weight: 1
        $x_2_7 = "/upload.php" ascii //weight: 2
        $x_1_8 = "history" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_ZZ_2147959946_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.ZZ"
        threat_id = "2147959946"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "31"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f1 d5 00 fa 4c 62 cc f4 0f 0b}  //weight: 1, accuracy: High
        $x_10_2 = {48 83 ec 28 41 b8 20 00 00 00 48 8d 15 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? 48 83 c4 28 e9}  //weight: 10, accuracy: Low
        $x_10_3 = {33 c9 49 3b c1 48 0f 45 c8 48 83 7f 18 10 48 8b c7 72 03 48 8b 07 48 83 7b 18 10 48 8b d3 72 03 48 8b 13 0f b6 04 01 41 88 04 10 49 ff c0 48 8d 41 01 4c 3b c6 7c c9}  //weight: 10, accuracy: High
        $x_10_4 = {2b d0 48 63 c2 33 d2 49 03 c1 49 f7 f1 48 03 d1 48 8b ce 48 83 7e 18 10 72 03 48 8b 0e 0f b6 02 88 04 0f}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_CI_2147960022_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.CI!MTB"
        threat_id = "2147960022"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "https://steamcommunity.com/profiles/76561199872628623/" ascii //weight: 2
        $x_2_2 = "Mozilla/5.0" ascii //weight: 2
        $x_2_3 = "msedge_elf.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_CCN_2147960052_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.CCN!MTB"
        threat_id = "2147960052"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 04 1f 32 03 88 45 c0 4c 89 7d c8 4c 89 7d d8 48 c7 45 e0 0f 00 00 00 c6 45 c8 00 41 b8 01 00 00 00 48 8d 55 c0 48 8d 4d c8 e8 ?? ?? 02 00 ?? 48 8d 55 c8 48 83 7d e0 10 48 0f 43 55 c8 4c 8b 45 d8 49 8b ce e8 ?? ?? 02 00 ?? 48 8b 55 e0 48 83 fa 10 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_PGAF_2147960396_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PGAF!MTB"
        threat_id = "2147960396"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e 00 00 00 00 00 00 3c 4e 6f 6e 65 3e 00 00 01 00 00 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 20 00 2f 00 63 00 [0-15] 2e 00 76 00 62 00 73 00 [0-42] 3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e}  //weight: 5, accuracy: Low
        $x_5_2 = {3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e 00 00 00 00 00 00 3c 4e 6f 6e 65 3e 00 00 01 00 00 00 63 6d 64 2e 65 78 65 20 2f 63 [0-15] 2e 76 62 73 [0-42] 3c 4e 6f 6e 65 3e 00 00 3c 4e 6f 6e 65 3e}  //weight: 5, accuracy: Low
        $x_5_3 = {2e 74 65 78 74 00 00 00 80 7b 00 00 00 10 00 00 00 7c 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 2e 72 64 61 74 61 00 00 c8 22 00 00 00 90 00 00 00 24 00 00 00 80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Amadey_PGAM_2147960709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.PGAM!MTB"
        threat_id = "2147960709"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {3c 4e 6f 6e 65 3e 00 50 3c 4e 6f 6e 65 3e 00 50 00 00 00 00 3c 4e 6f 6e 65 3e 00 50 01 00 00 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 20 00 2f 00 63 00 [0-15] 2e 00 76 00 62 00 73 00 [0-42] 3c 4e 6f 6e 65 3e 00 50 3c 4e 6f 6e 65 3e}  //weight: 5, accuracy: Low
        $x_5_2 = {3c 4e 6f 6e 65 3e 00 50 3c 4e 6f 6e 65 3e 00 50 00 00 00 00 3c 4e 6f 6e 65 3e 00 50 01 00 00 00 63 6d 64 2e 65 78 65 20 2f 63 [0-15] 2e 76 62 73 [0-42] 3c 4e 6f 6e 65 3e 00 50 3c 4e 6f 6e 65 3e}  //weight: 5, accuracy: Low
        $x_5_3 = {2e 74 65 78 74 00 00 00 80 7b 00 00 00 10 00 00 00 7c 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 2e 72 64 61 74 61 00 00 c8 22 00 00 00 90 00 00 00 24 00 00 00 80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (2 of ($x*))
}

rule Trojan_Win64_Amadey_AMY_2147962156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMY!MTB"
        threat_id = "2147962156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {89 d0 44 8d 14 12 ff c2 0f af c3 41 8d 72 01 4d 63 d2 48 63 f6 83 c0 0f 41 32 04 33 43 32 04 13 45 8a 14 09 41 29 c2 44 89 d0 c0 c0 04 41 88 04 09}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMY_2147962156_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMY!MTB"
        threat_id = "2147962156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8b c8 4c 2b f0 48 8b d7 41 8a 04 0e 40 32 c5 88 01 48 ff c1 48 ff ca}  //weight: 3, accuracy: High
        $x_2_2 = {44 8a 05 79 6e 01 00 48 8b 15 6a 6e 01 00 48 8b 0d 5b 6e 01 00 e8 ?? ?? ?? ?? 48 8b c8 ff 15 ?? ?? ?? ?? 44 8a 05 9e 6e 01 00 48 8b 15 8f 6e 01 00 48 8b 0d 80 6e 01 00 48 89 05 99 2a 02 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AMY_2147962156_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AMY!MTB"
        threat_id = "2147962156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {31 c0 48 8d 7c 24 38 b9 1a 00 00 00 c7 44 24 30 70 00 00 00 f3 ab 48 8d 05 7b 8c 00 00 c7 44 24 60 05 00 00 00 48 8d 4c 24 30 48 89 44 24 40 48 8d 05 68 8c 00 00 48 89 44 24 48 48 8d 05 6b 8c 00 00 48 89 44 24 50 c7 44 24 34 40}  //weight: 2, accuracy: High
        $x_1_2 = "StormDLL_Mutex123" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_YB_2147963149_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.YB!MTB"
        threat_id = "2147963149"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8d 50 ff 83 e2 1e 0f b6 54 14 50 30 54 08 f9 89 c2 83 e2 1f 0f b6 54 14 50 30 54 08 fa 48 83 c0 02 48 83 f8 27 75 d9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AYD_2147967811_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AYD!MTB"
        threat_id = "2147967811"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f b6 19 33 d2 41 8b c0 f7 f5 42 0f b6 04 32 44 03 d8 44 03 db 45 23 dd 7d 09 41 ff cb 45 0b dc 41 ff c3 49 63 cb 41 ff c0 8a 04 0c 41 88 01 49 ff c1 88 1c 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_CJX_2147974571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.CJX!MTB"
        threat_id = "2147974571"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {89 0d a6 74 05 00 c1 e9 10 81 e1 ff 7f 00 00 f7 e1 c1 ea 03 6b c2 1a 2b c8 b8 4f ec c4 4e 66 83 c1 61 66 89 0f}  //weight: 3, accuracy: High
        $x_2_2 = {48 8b c1 83 e0 0f 0f b6 84 10 ?? ?? ?? ?? 41 32 84 10 ?? ?? ?? ?? 49 ff c0 88 04 19 48 ff c1 49 81 f8 1e 01 00 00 72 d8 45 33 c0}  //weight: 2, accuracy: Low
        $x_1_3 = "SeDebugPrivilege" ascii //weight: 1
        $x_1_4 = "RtlCreateUserThread" ascii //weight: 1
        $x_1_5 = "Task To Run:" ascii //weight: 1
        $x_1_6 = "System Component Manager" ascii //weight: 1
        $x_1_7 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AG_2147979080_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AG!MTB"
        threat_id = "2147979080"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 c0 48 3d ?? ?? ?? ?? ?? ?? 8a 8c 04 ?? ?? ?? ?? 30 8c 04 ?? ?? ?? ?? 48 ff c0 eb}  //weight: 5, accuracy: Low
        $x_3_2 = "DKVMKVMKVMMicrosoft HvVMwareVMwareXenVMMXenVMMprl hypervVBoxVBoxVBoxbhyve bhyve" ascii //weight: 3
        $x_2_3 = "payload-keypayload-noncestage2-url" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AD_2147979922_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AD!MTB"
        threat_id = "2147979922"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"%s\"" ascii //weight: 1
        $x_1_2 = "\"type\":\"pong\"" ascii //weight: 1
        $x_1_3 = "\"type\":\"frame\",\"jpg\":\"%s\"" ascii //weight: 1
        $x_1_4 = "\"type\":\"result\",\"reqId\":\"%s\",\"ok\":%d,\"data\":\"%s\"" ascii //weight: 1
        $x_1_5 = "\"type\":\"progress\",\"op\":\"%s\",\"pct\":%d,\"note\":\"%s\"" ascii //weight: 1
        $x_1_6 = ".xmid" ascii //weight: 1
        $x_1_7 = "downloading module" ascii //weight: 1
        $x_1_8 = "loading module" ascii //weight: 1
        $x_1_9 = "ScreenInit" ascii //weight: 1
        $x_1_10 = "ScreenShot" ascii //weight: 1
        $x_1_11 = "ScreenFree" ascii //weight: 1
        $x_1_12 = "shell" ascii //weight: 1
        $x_1_13 = "launched" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_KZ_2147980129_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.KZ!MTB"
        threat_id = "2147980129"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {02 c0 8d 14 38 80 e2 07 b9 08 00 00 00 2a ca 41 b8 ?? ?? ?? ?? 41 d2 e8 8a ca b8 ?? ?? ?? ?? d2 e0 44 0a c0 40 0f b6 c7 6b c8 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 44 8a 0c 37 45 32 c8 48 8b 4b 10}  //weight: 4, accuracy: Low
        $x_1_2 = "DARKCORE01" ascii //weight: 1
        $x_1_3 = "IAT patcher" ascii //weight: 1
        $x_1_4 = "ANTI_SANDBOX" ascii //weight: 1
        $x_1_5 = "NtCreateThreadEx" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_AQ_2147981675_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.AQ!MTB"
        threat_id = "2147981675"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 8a 4c 07 01 42 32 8c 3c ?? ?? ?? ?? 42 88 8c 3c ?? ?? ?? ?? 49 ff c7 eb}  //weight: 5, accuracy: Low
        $x_4_2 = {44 8a 44 14 ?? 44 30 04 0f 48 ff c2 48 ff c1 eb}  //weight: 4, accuracy: Low
        $x_1_3 = "payload-keypayload-noncestage2" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_MK_2147982824_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey.MK!MTB"
        threat_id = "2147982824"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 b9 6e 74 56 65 72 73 69 6f 48 89 8c 24 10 01 00 00 c7 84 24 18 01 00 00 6e 5c 52 75 c6 84 24 1c 01 00 00 6e 0f 57 c0 0f 29 84 24 50 18}  //weight: 20, accuracy: High
        $x_15_2 = {48 8b 84 24 80 00 00 00 01 c0 48 8d 8c 24 20 01 00 00 66 89 01 66 c7 41 02 10 04 83 61 04 00 4c 8d 84 24 f0 00 00 00 49 c7 00 30}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Amadey_2147985337_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Amadey!atmn"
        threat_id = "2147985337"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Amadey"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "STEALERDLL.dll" ascii //weight: 4
        $x_3_2 = "web|Firefox|" ascii //weight: 3
        $x_3_3 = "im|Pidgin|" ascii //weight: 3
        $x_3_4 = "ssh|WinSCP|" ascii //weight: 3
        $x_2_5 = "Monero\\wallets\\" ascii //weight: 2
        $x_1_6 = "powershell -Command Compress-Archive -Path '" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

