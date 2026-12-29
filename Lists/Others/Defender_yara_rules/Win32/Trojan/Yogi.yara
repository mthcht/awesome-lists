rule Trojan_Win32_Yogi_A_2147979773_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.A!MTB"
        threat_id = "2147979773"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {83 bd bc fd ff ff 07 8d 85 a8 fd ff ff 68 0c 52 00 10 0f 47 85 a8 fd ff ff 50 8d 85 a4 fd ff ff c7 85 a4 fd ff ff 00 00 00 00 50 ff 15 ?? ?? ?? ?? 83 c4 0c 85 c0}  //weight: 20, accuracy: Low
        $x_10_2 = {66 0f 13 85 74 fe ff ff 0f 11 85 7c fe ff ff c7 85 48 ff ff ff 00 00 00 00 0f 11 85 38 ff ff ff c7 85 4c ff ff ff 00 00 00 00 e8 ?? ?? ?? ?? 83 bd 1c ff ff ff 07 8d 85 08 ff ff ff ff b5 18 ff ff ff 0f 47 85 08 ff ff ff 8d 8d 38 ff ff ff}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_B_2147980746_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.B!MTB"
        threat_id = "2147980746"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ba 33 00 00 00 66 89 55 ea b8 65 00 00 00 66 89 45 ec b9 32 00 00 00 66 89 4d ee ba 39 00 00 00 66 89 55 f0 b8 62 00 00 00 66 89 45 f2 b9 31 00 00 00 66 89 4d f4 ba 39 00 00 00 66 89 55 f6 33 c0 66 89 45 f8 68 03 00 1f 00 6a 02 8d 4d c8 51 6a 00 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_AB_2147982291_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.AB!MTB"
        threat_id = "2147982291"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {8a 0c 3a 8a 45 e8 32 c3 32 c1 88 04 3a 0f b6 c1 8a 4c 3a 01 03 d8 8b c3 c1 e8 08 32 45 e4 32 c1 88 44 3a 01 0f b6 c1 8a 4c 3a 02 03 d8 8b c3 c1 e8 10 32 45 e0 32 c1 88 44 3a 02 0f b6 c1 8a 4c 3a 03 03 d8 8b c3 c1 e8 18 32 45 dc 32 c1 88 44 3a 03 83 c2 04 0f b6 c1 03 d8 83 ee 01 75 a1}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_C_2147982305_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.C!MTB"
        threat_id = "2147982305"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {89 65 e8 89 4d 88 c7 01 00 00 00 00 c7 45 dc 42 79 40 56 c6 45 e0 3c}  //weight: 20, accuracy: High
        $x_10_2 = {8b 4d 94 03 cb 8d 55 dc 8b 01 3b 02 0f 85 ?? ?? ?? ?? 0f b6 41 04 3a 42 04}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_2147982854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi!atmn"
        threat_id = "2147982854"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Failed to allocate XMRig payload buffer." ascii //weight: 3
        $x_3_2 = "Failed to allocate WildRig payload buffer." ascii //weight: 3
        $x_3_3 = "\"mining_url\": \"stratum+tcp://rvn.2miners.com:16060\"," ascii //weight: 3
        $x_1_4 = "\"wallet\": \"RWZ66gYzdqfdpzGnQP5o8HjVwDjmKHWHP1\"," ascii //weight: 1
        $x_1_5 = "\"wallet\": \"46pZ7PWeGSnjNq6iY3QnpNKL5E7B3S2ixjQngjMu5RiPJQkPiPdLyH8h1YTsty6ZqDE4qVtGYkWs8Y9auPnsEL1QGECSbK5\"," ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Yogi_KK_2147983367_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.KK!MTB"
        threat_id = "2147983367"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {e1 0d 7c e5 50 6a 01 [0-10] a0 11 00 10 ff d0}  //weight: 20, accuracy: Low
        $x_10_2 = {32 8c 05 e4 fd ff ff 40 3b c2 72}  //weight: 10, accuracy: High
        $x_5_3 = "Local\\714A8790-6FA3-43AA-A2BC-BAF9DAC079FD" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_D_2147983498_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.D!MTB"
        threat_id = "2147983498"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Global\\BitsPersistPayload" wide //weight: 1
        $x_1_2 = "[3]PFRO: scripts.ini=%s gpt.ini=%s err=%lu" wide //weight: 1
        $x_1_3 = "Remove-Item env:_SC_VN -EA SilentlyContinue" wide //weight: 1
        $x_1_4 = "[4]InjectW7DAT" wide //weight: 1
        $x_1_5 = "[5]DetectPageSize" wide //weight: 1
        $x_1_6 = "[6]InjectESE" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_PM_2147983900_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.PM!MTB"
        threat_id = "2147983900"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {8b 45 ec 2b 45 e8 6a 40 68 00 30 00 00 50 6a 00 ff 15 ?? ?? ?? ?? 8b f8 85 ff 75 ?? ba ?? ?? ?? ?? e8 ?? ?? ?? ?? 50 e8 ?? ?? ?? ?? 83 c4 04 8d 77 02 eb ?? 8b 45 ec 8b 4d e8 2b c1 50 51 57 e8 ?? ?? ?? ?? 83 c4 0c 68 88 13 00 00 ff ?? ff}  //weight: 3, accuracy: Low
        $x_2_2 = {6a 00 6a 50 68 c4 88 02 10 56 ff 15 ?? ?? ?? ?? 89 45 dc 85 c0 75 ?? 56 ff 15}  //weight: 2, accuracy: Low
        $x_1_3 = "Detected sandbox environment" ascii //weight: 1
        $x_1_4 = "HARDWARE\\DESCRIPTION\\System\\BIOS" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_LR_2147984504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.LR!MTB"
        threat_id = "2147984504"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 56 48 81 ec 28 08 00 00 48 8b d9 48 85 c9 0f 84 ?? ?? ?? ?? 66 83 39 00 0f 84 ?? ?? ?? ?? e8 aa fd ff ff 48 85 c0 0f 84 ?? ?? ?? ?? ba 7b 59 cf 9f 48 8b c8}  //weight: 20, accuracy: Low
        $x_10_2 = {41 8d 50 01 81 fa 00 04 00 00 73 ?? 41 8b c0 44 8b c2 48 8d 0c 00 0f b7 04 19 66 89 44 0c 20 66 44 39 3c 53}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Yogi_LA_2147985131_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.LA!MTB"
        threat_id = "2147985131"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {88 4c 34 1c 46 83 fe 08 7c ?? 8b 4c 24 1c 33 f6 8b 44 24 20 8b d7 0f a4 d6 0a c1 e2 0a 0b d7 0f a4 d6 0a c1 e2 0a 0b d7 0f a4 d6 0a c1 e2 0a 0b d7 2b cb}  //weight: 20, accuracy: Low
        $x_10_2 = {8a 54 34 1c 8a ca 32 c8 b0 c0 2a 44 24 14 2a c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Yogi_LA_2147985131_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Yogi.LA!MTB"
        threat_id = "2147985131"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8a 0c 06 8d 51 9f 80 fa 1a 0f 92 c2 c0 e2 05 30 ca 42 88 14 3e 49 ff c7 48 ff c0 48 39 c7}  //weight: 20, accuracy: High
        $x_10_2 = {8b 54 24 28 0f b6 44 24 2c 48 c1 e0 20 48 09 d0 48 39 e8 75 ?? 0f 29 74 24 40 83 64 24 4f 00 41 b8 13 00 00 00 48 89 d9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

