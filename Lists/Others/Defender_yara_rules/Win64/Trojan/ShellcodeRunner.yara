rule Trojan_Win64_ShellcodeRunner_BK_2147839582_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BK!MTB"
        threat_id = "2147839582"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {01 d1 48 63 c9 44 0f b6 04 08 48 8b 44 24 08 0f b6 4c 24 06 48 c1 e1 02 48 01 c8 0f b6 4c 24 05 0f b6 14 08 44 31 c2 88 14 08 8a 44 24 05 04 01 88 44 24 05 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_DX_2147888945_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.DX!MTB"
        threat_id = "2147888945"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {29 c2 89 d0 c1 e0 02 01 d0 01 c0 01 d0 29 c1 89 ca 48 63 c2 0f b6 44 05 ?? 44 31 c0 89 c1 8b 45 fc 48 98 48 8d 15 [0-4] 88 0c 10 83 45 fc 01 8b 45 fc 3d fd 01 00 00 76}  //weight: 1, accuracy: Low
        $x_1_2 = {29 c2 89 d0 01 c0 01 d0 29 c1 89 ca 48 63 c2 0f b6 44 05 ?? 44 31 c0 89 c1 8b 45 fc 48 98 48 8d 15 [0-4] 88 0c 10 83 45 fc 01 8b 45 fc 3d fd 01 00 00 76}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RDA_2147896469_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RDA!MTB"
        threat_id = "2147896469"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 44 24 08 48 63 0c 24 0f be 04 08 48 8b 4c 24 18 48 63 54 24 04 0f be 0c 11 31 c8 88 c2 48 8b 44 24 08 48 63 0c 24 88 14 08 8b 44 24 04 83 c0 01 89 44 24 04 8b 04 24 83 c0 01 89 04 24}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AMMA_2147898696_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AMMA!MTB"
        threat_id = "2147898696"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 00 31 c6 89 f1 48 8b 15 ?? ?? ?? ?? 8b 45 fc 48 98 48 01 d0 89 ca 88 10 83 45 fc 01 8b 45 fc 48 63 d0 48 8b 05 ?? ?? ?? ?? 48 39 c2 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_BN_2147898712_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BN!MTB"
        threat_id = "2147898712"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 29 c2 44 6b c2 ?? 44 29 c0 89 c2 89 d0 83 c0 ?? 31 c1 48 8b 55 e0 8b 45 d4 48 98 88 0c 02 83 45 d4 01 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_BC_2147901504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BC!MTB"
        threat_id = "2147901504"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 c7 c0 60 00 00 00 65 48 8b 18 48 c7 c0 18 00 00 00 48 8b 1c 03 48 c7 c0 20 00 00 00 48 8b 1c 03 49 89 dc 48 8b 53 40}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KAD_2147901627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KAD!MTB"
        threat_id = "2147901627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 89 d0 41 29 c0 41 8d 40 ?? 66 31 01 83 c2}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KAD_2147901627_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KAD!MTB"
        threat_id = "2147901627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 01 d0 44 0f b6 00 0f b6 0d ?? ?? 00 00 8b 55 ?? 48 8b 45 ?? 48 01 d0 44 89 c2 31 ca 88 10 83 45}  //weight: 20, accuracy: Low
        $x_10_2 = {48 98 48 8d 15 ?? ?? 00 00 88 0c 10 8b 45 ?? 48 98 48 8d 15 ?? ?? 00 00 0f b6 04 10 83 f0 ?? 89 c1 8b 45}  //weight: 10, accuracy: Low
        $x_5_3 = "First 16 bytes of decrypted shellcode:" ascii //weight: 5
        $x_5_4 = "Shellcode executed" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_GPC_2147903401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GPC!MTB"
        threat_id = "2147903401"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "4989f941ba129689e2ffd54883c42085c074b6668b074801c385" ascii //weight: 5
        $x_5_2 = "4c4242524f57534552" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_GPE_2147903495_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GPE!MTB"
        threat_id = "2147903495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4c 89 ca 49 f7 d9 49 c1 f9 3f 41 83 e1 10 48 8b 74 24 48 4c 01 ce 48 8b 78 18 48 89 d8 48 8b 5c 24 58 48 8b 4c 24 38 49 89 c8 49 89 d1 48 89 fa 48 89 cf}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_GPF_2147903496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GPF!MTB"
        threat_id = "2147903496"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "ZmZmYzNDM3MmUzMT" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_GPD_2147903871_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GPD!MTB"
        threat_id = "2147903871"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8b 74 24 40 48 8d 56 f0 48 89 54 24 40 48 f7 da 48 c1 fa 3f 83 e2 10 48 8b 4c 24 48 48 01 ca 48 89 54 24 48 90 48 8b 5c 24 50 41 b8 01 00 00 00 48 8b 44 24 60}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ASDF_2147904263_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ASDF!MTB"
        threat_id = "2147904263"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {45 33 e4 48 89 44 24 ?? 44 89 a4 24 c4 00 00 00 49 8b d6 44 8b 45 ?? 48 8b cb 45 8d 4c 24 40 ff 15 ?? ?? ?? 00 48 8b 05}  //weight: 2, accuracy: Low
        $x_2_2 = {4c 8b cd 44 89 64 24 28 45 33 c0 33 d2 48 89 74 24 20 48 8b cb ff 15 ?? ?? ?? 00 48 85 c0}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CL_2147905955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CL!MTB"
        threat_id = "2147905955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 00 31 c6 89 f1 48 8b 15 ?? ?? ?? 00 8b 45 fc 48 98 48 01 d0}  //weight: 2, accuracy: Low
        $x_2_2 = {31 c1 48 8b 55 ?? 8b 45 ?? 48 98 88 0c 02 83 45}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CK_2147906191_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CK!MTB"
        threat_id = "2147906191"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 f7 e6 48 c1 ea 07 48 69 c2 ff 00 00 00 48 8b ce 48 2b c8 40 32 f9 40 30 bc 1d ?? ?? 00 00 48 ff c3 48 83 c6 ?? 48 81 fe}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CM_2147906243_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CM!MTB"
        threat_id = "2147906243"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 39 d2 74 4e 8d 4b 01 0f b6 d9 0f b6 c9 8a 84 0c ?? ?? 00 00 46 8d 04 18 45 0f b6 d8 45 0f b6 c0 42 8a b4 04 ?? ?? 00 00 40 88 b4 0c ?? ?? 00 00 42 88 84 04 ?? ?? 00 00 02 84 0c ?? ?? 00 00 0f b6 c0 8a 84 04 ?? ?? 00 00 41 30 04 11 48 ff c2 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKV_2147906248_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKV!MTB"
        threat_id = "2147906248"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 33 c0 4c 8d 0d ?? ?? ?? ?? 4c 2b c8 48 8b c8 66 ?? 41 0f b6 14 09 48 8d 49 01 80 ea 06 41 ff c0 88 51 ff 41 83 f8 0c 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RO_2147907142_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RO!MTB"
        threat_id = "2147907142"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "C:\\Users\\39392\\OneDrive\\Desktop\\Test1\\x64\\Debug\\Test1.pdb" ascii //weight: 5
        $x_2_2 = "%s%s%p%s%zd%s%d%s%s%s%s%s" ascii //weight: 2
        $x_1_3 = "Stack pointer corruption" ascii //weight: 1
        $x_1_4 = "Stack memory corruption" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KAF_2147907240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KAF!MTB"
        threat_id = "2147907240"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 ff c1 48 31 c0 8b 04 8e 41 51 4d 31 c9 49 ff c1 4d 85 c9 0f 84 ?? ?? ?? ?? 41 59 48 01 d8 4c 39 08}  //weight: 1, accuracy: Low
        $x_1_2 = {4d 31 c0 4d 85 c0 0f 85 ?? ?? ?? ?? 49 ff c0 4d 85 c0 0f 84 ?? ?? ?? ?? 41 58 48 01 d8 4c 39 08}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RP_2147908480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RP!MTB"
        threat_id = "2147908480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {40 55 48 8d ac 24 90 fd ff ff 48 81 ec 70 03 00 00 41 b8 04 01 00 00 48 8d 55 60 33 c9 ff 15}  //weight: 1, accuracy: High
        $x_1_2 = "qweasd321zxc" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RP_2147908480_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RP!MTB"
        threat_id = "2147908480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 31 c9 48 c7 c2 ?? ?? 00 00 41 b8 00 10 00 00 44 8d 49 40 48 ff 15 ?? ?? ?? ?? e8 00 00 00 00 5e 48 81 c6 ?? ?? ?? ?? 48 89 c7 48 c7 ?? ?? ?? ?? 00 48 89 c2 90 a4 90 e2 fb ff e2}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RP_2147908480_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RP!MTB"
        threat_id = "2147908480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "InternetOpenUrlW" ascii //weight: 1
        $x_1_2 = "InternetReadFile" ascii //weight: 1
        $x_1_3 = ".amazonaws.com/config/config.txt" wide //weight: 1
        $x_10_4 = "dick.exe" wide //weight: 10
        $x_1_5 = "afhost" wide //weight: 1
        $x_10_6 = "C:\\users\\public\\music\\ttmnq\\vbox\\" wide //weight: 10
        $x_1_7 = "C:\\users\\public\\pictures\\" wide //weight: 1
        $x_1_8 = "Failed to download file: " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RP_2147908480_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RP!MTB"
        threat_id = "2147908480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "InternetOpenUrlW" ascii //weight: 1
        $x_1_2 = "InternetReadFile" ascii //weight: 1
        $x_1_3 = {2e 00 73 00 33 00 2e 00 61 00 70 00 2d 00 65 00 61 00 73 00 74 00 2d 00 31 00 2e 00 61 00 6d 00 61 00 7a 00 6f 00 6e 00 61 00 77 00 73 00 2e 00 63 00 6f 00 6d 00 2f 00 [0-16] 2f 00 [0-16] 2e 00 74 00 78 00 74 00}  //weight: 1, accuracy: Low
        $x_10_4 = "dick.exe" wide //weight: 10
        $x_10_5 = {63 6d 64 20 2f 63 20 73 74 61 72 74 20 2f 6d 69 6e 20 43 3a 5c 44 6f 63 75 6d 65 6e 74 73 20 61 6e 64 20 53 65 74 74 69 6e 67 73 5c ?? ?? ?? ?? ?? ?? ?? 5c [0-16] 5c 64 6f 77 6e 2e 65 78 65}  //weight: 10, accuracy: Low
        $x_1_6 = "steam_api64.dll" wide //weight: 1
        $x_1_7 = "afhost" wide //weight: 1
        $x_10_8 = "C:\\users\\public\\music\\ttmnq\\vbox\\" wide //weight: 10
        $x_1_9 = "C:\\users\\public\\pictures\\" wide //weight: 1
        $x_1_10 = "File downloaded successfully to" wide //weight: 1
        $x_1_11 = "Failed to download file: " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 7 of ($x_1_*))) or
            ((3 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_CCID_2147908511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CCID!MTB"
        threat_id = "2147908511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 04 00 00 00 00 41 b9 40 00 00 00 41 b8 00 10 00 00 ba 01 00 00 00 33 c9 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AG_2147910345_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AG!MTB"
        threat_id = "2147910345"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {45 31 c0 4d 89 f9 48 89 d9 89 c2 ff 15 e1 8d 01 00 85 c0 0f 84 19 01 00 00 c7 44 24 20 00 00 00 00 8b 9c 24 94 00 00 00 45 31 c9 45 31 c0 0f b7 bc 24 a4 00 00 00 ba 04 00 00 00 48 8d 0d 20 38 00 00 ff 15 b2 8d 01 00 48 89 c6 48 85 c0 0f 84 de 00 00 00 41 b9 60 ea 00 00 41 b8 20 4e 00 00 ba 20 4e 00 00 48 89 c1 c7 44 24 20 60 ea 00 00 ff 15 bc 8d 01 00 45 31 c9}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AG_2147910345_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AG!MTB"
        threat_id = "2147910345"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {8d 7a 9f 66 83 ff 05 0f 86 57 01 00 00 8d 7a bf 83 ea 37 09 c2 66 83 ff 05 0f 46 c2 83 c1 02 41 88 00 49 83 c1 04 49 83 c0 01 83 f9 41 74 2d 41 39 ca 7e 28 41 0f b7 01 8d 50 d0 66 83 fa 09 77 93 c1 e0 04 41 0f b7 51 02 8d 7a d0 66 83 ff 09 77 ae 83 ea 30 09 d0 eb c3}  //weight: 6, accuracy: High
        $x_1_2 = "%ProgramData%\\Windows\\WinHelpersshell32.Shell" ascii //weight: 1
        $x_1_3 = "Sleep" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AG_2147910345_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AG!MTB"
        threat_id = "2147910345"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0f b6 44 05 ?? 89 c2 8b 85 ?? ?? 00 00 48 98 0f b6 84 05 ?? ?? 00 00 31 d0 89 c2 8b 85 ?? ?? 00 00 48 98 88 54 05 ?? 83 85 ?? ?? 00 00 01 83 85 ?? ?? 00 00 01 8b 85 ?? ?? 00 00 3b 85}  //weight: 4, accuracy: Low
        $x_4_2 = {0f b6 44 05 ?? 89 c2 8b 85 ?? ?? 00 00 48 98 0f b6 44 05 ?? 31 d0 89 c2 8b 85 ?? ?? 00 00 48 98 88 54 05 ?? 83 85 ?? ?? 00 00 01 83 85 ?? ?? 00 00 01 8b 85 ?? ?? 00 00 3b 85}  //weight: 4, accuracy: Low
        $x_1_3 = {41 b9 40 00 00 00 41 b8 00 30 00 00 ba 7d 03 00 00 b9 00 00 00 00 48 8b 05 ?? ?? ?? 00 ff d0 48 89}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((2 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_ADS_2147910789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ADS!MTB"
        threat_id = "2147910789"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {33 c8 8b c1 25 ad 58 3a ff c1 e0 07 33 c8 8b c1 25 8c df ff ff c1 e0 0f 33 c8 8b c1 c1 e8 12 33 c1 49 3b c5 0f 87 67 fe ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AH_2147911299_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AH!MTB"
        threat_id = "2147911299"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {8b 43 fc 85 c0 74 1f 44 8b 03 44 8b c8 8b 53 f8 4d 03 c6 49 03 d4 48 8b ce e8 02 fc ff ff 85 c0 0f 84 c2 00 00 00 41 0f b7 45 06 ff c7 48 83 c3 28 3b f8 75 cb}  //weight: 6, accuracy: High
        $x_2_2 = "Can't write shellcode 0x%X" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AH_2147911299_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AH!MTB"
        threat_id = "2147911299"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b f8 48 8b f1 b9 ?? ?? 00 00 f3 a4 41 b9 40 00 00 00 41 b8 00 30 00 00 ba ?? ?? 00 00 33 c9 ff 15}  //weight: 2, accuracy: Low
        $x_2_2 = "Shellcode is written to allocated memory!" ascii //weight: 2
        $x_1_3 = "msfhe byhlcodhShel1" ascii //weight: 1
        $x_1_4 = "heX  hlcodhShel1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_GPAX_2147915639_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GPAX!MTB"
        threat_id = "2147915639"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "BtrMEduPNfN.(*endpointList).StateTypeName" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KGG_2147920136_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KGG!MTB"
        threat_id = "2147920136"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 2b d0 0f b6 08 88 0c 02 48 8d 40 01 49 83 e8 01 75 f0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CG_2147921475_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CG!MTB"
        threat_id = "2147921475"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 c9 41 b8 ?? ?? ?? ?? 41 b9 40 00 00 00 e8 ?? ?? ?? ?? 48 85 c0 74 ?? 48 89 c6 48 8d 15 ?? ?? ?? ?? 41 b8 ?? ?? 00 00 48 89 c1 e8 ?? ?? ?? ?? 48 c7 44 24 ?? 00 00 00 00 c7 44 24 ?? 00 00 00 00 31 c9 31 d2 49 89 f0 45 31 c9 e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_EXP_2147921715_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.EXP!MTB"
        threat_id = "2147921715"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 45 e4 20 48 8b 05 43 a0 04 00 48 89 05 0c a0 04 00 eb 65}  //weight: 1, accuracy: High
        $x_1_2 = {8b 05 8e a0 04 00 48 8b 0d bb a0 04 00 31 04 31 48 83 c6 04}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_HMM_2147921722_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.HMM!MTB"
        threat_id = "2147921722"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 08 80 f1 03 88 08 44 0f b6 c1 f6 c2 01 75 07 41 80 f0 02 44 88 00 ff c2 48 ff c0 3b d7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_HNB_2147921839_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.HNB!MTB"
        threat_id = "2147921839"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {46 61 69 6c 65 64 20 69 6e 20 63 68 61 6e 67 69 6e 67 20 70 72 6f 74 65 63 74 69 6f 6e 20 28 25 75 29 [0-16] 46 61 69 6c 65 64 20 69 6e 20 63 68 61 6e 67 69 6e 67 20 70 72 6f 74 65 63 74 69 6f 6e 20 62 61 63 6b 20 28 25 75 29}  //weight: 2, accuracy: Low
        $x_1_2 = "FC-48-83-E4-F0-E8" ascii //weight: 1
        $x_1_3 = "C0-00-00-00-41-51" ascii //weight: 1
        $x_1_4 = "NtCreateThreadEx Hooked" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_1_*))) or
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_GM_2147922488_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GM!MTB"
        threat_id = "2147922488"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "main.xorDecrypt" ascii //weight: 2
        $x_2_2 = "main.xorEncrypt" ascii //weight: 2
        $x_2_3 = "main.generateKey" ascii //weight: 2
        $x_1_4 = "main.base64Decode" ascii //weight: 1
        $x_1_5 = "main.decryptAES" ascii //weight: 1
        $x_2_6 = "main.downloadData" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_RPA_2147926892_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RPA!MTB"
        threat_id = "2147926892"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8d 45 f0 49 89 c1 48 8d 45 f8 49 89 c0 48 b8 7e 13 00 00 00 00 00 00 49 89 c3 48 8d 05 3c 13 00 00 49 89 c2 4c 89 d1 4c 89 da}  //weight: 10, accuracy: High
        $x_1_2 = {b8 00 30 00 00 48 89 44 24 20 48 8d 45 d8 49 89 c1 48 b8 00 00 00 00 00 00 00 00 49 89 c0 48 8d 45 e0 49 89 c3 48 8b 45 e8 49 89 c2 4c 89 d1 4c 89 da 4c 8b 1d 04 80 03 00 41 ff d3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RPA_2147926892_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RPA!MTB"
        threat_id = "2147926892"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2e 74 65 78 74 00 00 00 e6 6a 0c 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 2e 72 64 61 74 61 00 00 34 18 02 00 00 80 0c 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61 00 00 00 34 89 00 00 00 a0 0e 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 70 64 61 74 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CCJR_2147927756_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CCJR!MTB"
        threat_id = "2147927756"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 4d e0 48 8d 45 c0 48 89 44 24 28 45 33 c9 45 33 c0 48 89 5c 24 20 33 d2 ff 15}  //weight: 2, accuracy: High
        $x_1_2 = {4c 8d 4d d0 ba 20 f2 08 00 41 b8 40 00 00 00 48 8b cb ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MAZ_2147933870_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MAZ!MTB"
        threat_id = "2147933870"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 d2 41 0f b6 c0 41 c0 e0 02 48 f7 f1 41 02 d0 02 d1 30 14 19 48 ff c1 48 3b cf 0f 82 7a ff ff ff}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CLZ_2147934086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CLZ!MTB"
        threat_id = "2147934086"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 d2 4d 63 c2 4d 3b c1 48 8d 49 ?? 48 0f 45 d0 0f b6 04 1a 30 41 ff 33 c0 4d 3b c1 41 0f 45 c2 44 8d 50 01 48 8d 42 01 49 83 eb 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PKZ_2147935244_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PKZ!MTB"
        threat_id = "2147935244"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "explorer.exe" wide //weight: 2
        $x_2_2 = "Allocate memory Success" ascii //weight: 2
        $x_2_3 = "Failed to write shellcode to memory" ascii //weight: 2
        $x_2_4 = "Inject successfully" ascii //weight: 2
        $x_1_5 = "Got handle to thread" ascii //weight: 1
        $x_1_6 = "CreateToolhelp32Snapshot" ascii //weight: 1
        $x_1_7 = "Process32FirstW" ascii //weight: 1
        $x_1_8 = "GlobalMemoryStatusEx" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ZIN_2147935851_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ZIN!MTB"
        threat_id = "2147935851"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {31 c0 48 8b 7c 24 50 48 8b 94 24 88 00 00 00 4c 8b 84 24 d0 00 00 00 4c 8b 8c 24 c8 00 00 00 48 39 c5 74 ?? 48 83 f8 10 0f 84 ?? ?? ?? ?? 41 8a 0c 01 41 30 0c 02 48 ff c0 eb e4 49 83 f8 f0 0f 84}  //weight: 7, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_A_2147936267_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.A!MTB"
        threat_id = "2147936267"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {b9 85 1f ab 3b 81 f1 69 e0 54 c4 89 88 1c 00 00 00 b9 d1 53 e4 2a 81 f1 59 23 f7 2a 89 88 20 00 00 00}  //weight: 15, accuracy: High
        $x_10_2 = {66 c7 84 24 c0 01 00 00 f6 fe c7 84 24 54 02 00 00 79 3b 61 23 c7 84 24 64 02 00 00 c3 98 c1 13 c7 84 24 60 02 00 00 fc 27 6e ea}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_A_2147936267_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.A!MTB"
        threat_id = "2147936267"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {b8 1f 00 00 00 66 89 44 24 68 b8 1f 00 00 00 66 89 44 24 6a b8 16 00 00 00 66 89 44 24 6c b8 17 00 00 00 66 89 44 24 6e b8 04 00 00 00 66 89 44 24 70 b8 13 00 00 00 66 89 44 24 72 b8 02}  //weight: 20, accuracy: High
        $x_15_2 = {48 63 44 24 24 0f b7 44 44 50 35 ab 00 00 00 48 63 4c 24 24 66 89 44 4c 50}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_A_2147936267_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.A!MTB"
        threat_id = "2147936267"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 2d b7 0d 00 00 48 8d be 00 f0 ff ff bb 00 10 00 00 50 49 89 e1 41 b8 04 00 00 00 48 89 da 48 89 f9 48 83 ec 20 ff d5 48 8d 87 af 01 00 00 80 20 7f 80 60 28 7f 4c 8d 4c 24 20 4d 8b 01 48 89 da 48 89 f9 ff d5}  //weight: 2, accuracy: High
        $x_2_2 = {53 56 57 55 48 8d 35 aa ef c0 ff 48 8d be db 0f f1 ff 48 8d 87 9c 41 4d 00 ff 30 c7 00 5c 24 97 9c 50 57 31 db 31 c9 48 83 cd ff e8 50 00 00 00 01 db 74 02}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_B_2147936273_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.B!MTB"
        threat_id = "2147936273"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 55 fc 48 8b 45 f0 41 b8 23 00 00 00 48 89 c1 e8 ?? ?? ff ff 48 89 45 e8 e8 ?? ?? 00 00 48 98 48 89 45 e0 48 8b 45 e0 48 89 c2 48 83 ea 01 48 89 55 d8 48 83 c0 0f 48 c1 e8 04 48 c1 e0 04 e8}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_B_2147936273_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.B!MTB"
        threat_id = "2147936273"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 4c 24 48 2b c8 8b c1 8b 4c 24 4c 48 8b 54 24 50 48 03 d1 48 8b ca 48 c7 44 24 20 00 00 00 00 4c 8d 4c 24 70 44 8b c0 48 8b d1 48 8b 4c 24 60 ff 94 24 a8 00 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 44 24 44 8b 4c 24 40 03 c8 8b c1 0f b6 4c 24 44 8b 54 24 40 23 d1 8b ca d1 e1 2b c1 8b 4c 24 40 88 84 0c e0 02 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NR_2147936333_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NR!MTB"
        threat_id = "2147936333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {22 47 5e 22 fa 19 41 28 8d d0 72 aa 46 b7 aa 85 b8 3b 38 85 1a}  //weight: 2, accuracy: High
        $x_1_2 = {80 32 f1 45 b7 ff 4d 56 5e eb 17 bb 74 ea 1c db a3 3d 74 37 74 b0 fa 56 be bf 87 d6 c4 cd}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NR_2147936333_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NR!MTB"
        threat_id = "2147936333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 33 c4 48 89 44 24 ?? 48 8b 4a 08 45 33 c9 48 c7 44 24 ?? 00 00 00 00 ba 00 00 00 10 c7 44 24 28 80 00 00 00 c7 44 24 20 03 00 00 00}  //weight: 2, accuracy: Low
        $x_1_2 = {48 89 5c 24 ?? 33 d2 48 8b c8 48 89 7c 24 70}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NR_2147936333_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NR!MTB"
        threat_id = "2147936333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {84 00 c6 80 b0 22 00 00 00 83 3d 0d c3 1c 00 00 0f 85 fc 02 00 00 83 b8 70 22 00 00 00 74 14 48 89 44 24 30 e8 74 cf ff ff}  //weight: 3, accuracy: High
        $x_2_2 = {48 8b 4c 24 20 48 8b 51 30 48 8b 9a a0 00 00 00 48 8d 05 b1 ff 21 00 e8 ec 24 fe ff 48 85 c0 0f 95 c1 0f b6 54 24 15 09 d1 88 4c 24 17}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NR_2147936333_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NR!MTB"
        threat_id = "2147936333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 45 d0 41 b9 ?? 00 00 00 49 89 d0 ba ?? ?? 00 00 48 89 c1 e8 ?? ?? ff ff 48 8b 85 ?? ?? 00 00 48 8d 15 ?? ?? 00 00 48 89 c1 48 8b 05}  //weight: 2, accuracy: Low
        $x_1_2 = {ff d0 48 89 85 ?? ?? 00 00 4c 8b 95 ?? ?? 00 00 48 8b 85 ?? ?? 00 00 c7 44 24 ?? ?? 00 00 00 41 b9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NR_2147936333_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NR!MTB"
        threat_id = "2147936333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 14 0f 4c 8b 04 24 4c 8b 4c 24 08 4d 89 c2 49 c1 e0 17 4d 31 d0 4d 89 c2 49 c1 e8 11 4d 31 d0 4d 31 c8 4d 89 ca 49 c1 e1 1a 4d 31 c1}  //weight: 2, accuracy: High
        $x_2_2 = {4c 89 0c 24 48 b9 b9 e5 e4 1c 6d 47 58 bf 49 31 c9 4d 85 d2 4d 0f 44 d1 4c 89 54 24 08 31 c9 eb 06}  //weight: 2, accuracy: High
        $x_1_3 = "Go build ID" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NR_2147936333_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NR!MTB"
        threat_id = "2147936333"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 85 98 01 00 00 48 98 0f b6 95 8b 01 00 00 88 94 05 80 00 00 00 83 85 9c 01 00 00 01 81 bd 9c 01 00 00 ff 00 00 00 0f 8e 60 ff ff ff c7 85 9c 01 00 00 00 00 00 00 c7 85 98 01 00 00 00 00 00 00 c7 85 94 01 00 00 00 00 00 00 e9 00 01 00 00 8b 85 9c 01 00 00}  //weight: 2, accuracy: High
        $x_1_2 = {0f b6 94 05 80 00 00 00 8b 85 94 01 00 00 4c 63 c0 48 8b 85 c0 01 00 00 4c 01 c0 31 ca 88 10 83 85 94 01 00 00 01 8b 85 94 01 00 00 3b 85 c8 01 00 00 0f 8c ee fe ff ff}  //weight: 1, accuracy: High
        $x_1_3 = "security_audit" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SMW_2147936578_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SMW!MTB"
        threat_id = "2147936578"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {2b c2 88 44 24 4e 0f b6 44 24 4e 0f b6 84 04 20 01 00 00 88 44 24 4f 8b 44 24 54 0f b6 4c 24 4f 48 8b 94 24 88 00 00 00 0f b6 04 02 33 c1 8b 4c 24 54 48 8b 94 24 88 00 00 00 88 04 0a}  //weight: 2, accuracy: High
        $x_3_2 = {48 33 c0 4d 33 d2 49 83 c2 60 65 49 8b 02 48 8b 40 18 48 8b 40 10 48 8b 00 48 8b 00 48 8b 40 30}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MLZ_2147936781_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MLZ!MTB"
        threat_id = "2147936781"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f 10 00 4c 8d 4c 24 20 ba b1 01 00 00 41 0f 11 00 0f 10 48 10 41 0f 11 48 10 0f 10 40 20 41 0f 11 40 20 0f b6 48 ?? 41 88 48 30 41 b8 20 00 00 00 48 8b cb ff 15 8a 1e 00 00 48 8d 0d 13 21 00 00 e8 ?? ?? ?? ?? ff d3 33 c0 48 8b 4c 24 28 48 33 cc e8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_TPZ_2147936968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.TPZ!MTB"
        threat_id = "2147936968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b 8d 00 01 00 00 48 03 c8 48 8b c1 0f b6 00 0f b6 8d ?? ?? ?? ?? 33 c1 48 8b 4d 08 48 8b 95 00 01 00 00 48 03 d1 48 8b ca 88 01 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RPD_2147939684_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RPD!MTB"
        threat_id = "2147939684"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Failed to take process snapshot!" ascii //weight: 10
        $x_10_2 = "Failed to retrieve first process!" ascii //weight: 10
        $x_10_3 = "Ven_sign" ascii //weight: 10
        $x_1_4 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_10_5 = "chonging" wide //weight: 10
        $x_1_6 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders" wide //weight: 1
        $x_1_7 = "Startup" wide //weight: 1
        $x_10_8 = "%ProgramData%\\Venlnk" wide //weight: 10
        $x_1_9 = "Process is running, exiting..." wide //weight: 1
        $x_1_10 = "\\static.ini" wide //weight: 1
        $x_10_11 = "OpenAi_Service" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_RPS_2147939685_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.RPS!MTB"
        threat_id = "2147939685"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Task created successfully!" ascii //weight: 1
        $x_1_2 = "Failed to take process snapshot!" ascii //weight: 1
        $x_1_3 = "Failed to retrieve first process!" ascii //weight: 1
        $x_10_4 = "Ven_sign" ascii //weight: 10
        $x_1_5 = "Failed to open registry key." wide //weight: 1
        $x_1_6 = "Failed to read registry value." wide //weight: 1
        $x_10_7 = "Software\\DeepSer" wide //weight: 10
        $x_1_8 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_10_9 = "OpenAi_Service" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHB_2147941646_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHB!MTB"
        threat_id = "2147941646"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 85 88 00 00 00 48 8d 55 28 48 8d 4d 58 ff 95 88 00 00 00}  //weight: 10, accuracy: High
        $x_5_2 = {c7 45 04 00 00 00 00 8b 85 ?? ?? 00 00 89 45 28 8b 85 98 01 00 00 89 45 2c 48 8b 85 90 01 00 00}  //weight: 5, accuracy: Low
        $x_1_3 = {73 50 61 79 6c 6f 61 64 53 69 7a 65 00 00 00 00 70 50 61 79 6c 6f 61 64 44 61 74 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ALV_2147942873_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ALV!MTB"
        threat_id = "2147942873"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 ff c1 49 63 c9 48 8d 95 ?? ?? ?? ?? 48 03 d1 0f b6 0a 41 88 0b 44 88 02 45 02 03 41 0f b6 d0 44 0f b6 84 15 ?? ?? ?? ?? 45 30 02 49 ff c2 48 83 eb 01 75 92}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_C_2147945037_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.C!MTB"
        threat_id = "2147945037"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 0f b6 0c 12 69 c0 ?? ?? ?? ?? 05 ?? ?? 00 00 41 89 c0 41 c1 e8 ?? 44 31 c1 41 88 0c 14 48 83 c2 ?? 48 83 fa ?? 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_C_2147945037_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.C!MTB"
        threat_id = "2147945037"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 0c 07 30 08 48 8d 40 01 48 83 ea 01 75 ?? eb ?? f3 0f 6f 03 f3 0f 6f 0e 0f 57 c8 f3 0f 7f 0b 48 83 c3 ?? 49 83 c6 ?? 48 83 ef ?? 48 83 c5 ?? 0f 11 36 49 83 ef}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_C_2147945037_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.C!MTB"
        threat_id = "2147945037"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 b9 b7 63 74 76 a7 11 8d 28 49 29 f9 4d 89 c8 49 3b c0 41 b8 08 00 00 00 41 ba 14 00 00 00 45 0f 44 d0 4d 63 04 12 4c 03 c3 41 ff e0}  //weight: 20, accuracy: High
        $x_10_2 = {b9 b8 63 74 76 29 f9 be b8 63 74 76 45 31 c9 8b c9 48 3b d1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_C_2147945037_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.C!MTB"
        threat_id = "2147945037"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 2b d4 4d 01 f1 45 8b ec 48 89 e9 41 83 e5 ?? 48 c1 e9 ?? 49 bb ff 00 ff 00 ff 00 ff 00 49 23 cb 49 23 eb 48 03 e9 48 b9 ?? 00 01 00 01 00 01 00 48 83 c1 ?? 48 0f af cd 48 c1 e9 ?? 48 01 c8 b9 ?? 00 00 00 48 83 e9 ?? 4c 39 e9}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_DEL_2147945717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.DEL!MTB"
        threat_id = "2147945717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 f7 e8 41 03 d0 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 33 41 0f b6 c0 41 ff c0 2a c1 04 38 41 30 41 ff 41 83 f8 0e 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXA_2147945954_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXA!MTB"
        threat_id = "2147945954"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {ff d0 48 89 45 f8 48 83 7d f8 00 75 07 b8 01 00 00 00 eb 1c 8b 55 ec 48 8b 45 f8 89 10 48 8b 45 f8 48 89 45 f0 48 8b 45 f0 ff d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MZZ_2147946990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MZZ!MTB"
        threat_id = "2147946990"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 00 88 04 19 48 ff c1 48 ff ca 48 3b ce 72 ?? 49 8b cd 8d 41 01 30 04 19 48 ff c1 48 3b ce 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MVC_2147947168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MVC!MTB"
        threat_id = "2147947168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 8b c0 33 d2 48 8b c3 48 ff c3 48 f7 f6 0f b6 0c 2a 41 30 08 48 8b cf e8 ?? ?? ?? ?? 48 3b d8 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_BOF_2147947428_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BOF!MTB"
        threat_id = "2147947428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 2d 70 08 00 00 0f b6 00 48 8b 95 08 08 00 00 48 89 d1 48 0f af 8d e8 07 00 00 48 8b 95 00 08 00 00 48 01 d1 48 8b 95 d0 07 00 00 48 01 ca 32 85 ff 07 00 00 88 02}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PSG_2147947445_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PSG!MTB"
        threat_id = "2147947445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {72 b7 48 8b 85 d8 07 00 00 48 89 85 c8 07 00 00 48 8b 85 c8 07 00 00 ff d0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PCP_2147947501_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PCP!MTB"
        threat_id = "2147947501"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 85 fc 0f 00 00 0f b6 44 05 a0 32 85 0f 10 00 00 89 c2 48 8b 85 00 10 00 00 88 10 8b 85 ?? ?? ?? ?? d1 e8 00 85 0f 10 00 00 48 83 85 00 10 00 00 01 83 85 fc 0f 00 00 02 8b 85 fc 0f 00 00 3b 85 ec 0f 00 00 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHC_2147947688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHC!MTB"
        threat_id = "2147947688"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {b9 04 01 00 00 48 89 c7 48 89 d6 f3 48 a5 c6 85 ?? 07 00 00 42 48 c7 85 ?? 07 00 00 20 08 00 00 48 8b 85 ?? 07 00 00 41 b9 40 00 00 00 41 b8 00 30 00 00}  //weight: 20, accuracy: Low
        $x_20_2 = {b9 04 01 00 00 48 89 c7 48 89 d6 f3 48 a5 48 b8 01 02 03 04 05 06 07 08 48 ba 09 0a 0b 0c 0d 0e 0f 10}  //weight: 20, accuracy: High
        $x_30_3 = {48 01 d0 0f b6 00 48 8b 8d ?? 07 00 00 48 8b 95 ?? 07 00 00 48 01 ca 32 85 ?? 07 00 00 88 02}  //weight: 30, accuracy: Low
        $x_30_4 = {8b 85 7c 08 00 00 48 98 0f b6 44 05 30 32 85 57 08 00 00 89 c2 8b 85 7c 08 00 00 48 98 88 54 05 30}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_20_*))) or
            ((2 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_MLD_2147947764_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MLD!MTB"
        threat_id = "2147947764"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {01 d0 0f b6 c0 48 98 0f b6 44 05 a0 88 85 fe 10 00 00 48 8d 95 d0 08 00 00 48 8b 85 ?? 11 00 00 48 01 d0 0f b6 00 32 85 fe 10 00 00 48 8d 8d a0 00 00 00 48 8b 95 ?? 11 00 00 48 01 ca 88 02 48 83 85 ?? 11 00 00 01 48 81 bd 38 11 00 00 1f 08 00 00 0f 86}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_GFN_2147948148_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GFN!MTB"
        threat_id = "2147948148"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 e9 03 d1 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 3a 0f b6 ?? 2a c2 04 32 41 30 00 ff c1 4d 8d 40 01 83 f9 0f 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ZZI_2147948591_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ZZI!MTB"
        threat_id = "2147948591"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 98 0f b6 44 05 80 88 85 ?? 00 00 00 48 8b 95 b0 00 00 00 48 8b 85 ?? 00 00 00 48 01 d0 0f b6 00 48 8b 8d b0 00 00 00 48 8b 95 88 00 00 00 48 01 ca 32 85 86 00 00 00 ?? 02 48 83 85 88 00 00 00 01 48 8b 85 ?? 00 00 00 48 3b 85 b8 00 00 00 0f 82}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CB_2147949573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CB!MTB"
        threat_id = "2147949573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {ba 5c 00 00 00 48 89 c1 e8 ?? ?? ?? ?? 48 89 85 ?? ?? ?? ?? 48 83 bd ?? ?? ?? ?? ?? 74 ?? 48 8b 85 ?? ?? ?? ?? c6 00 00 b9 ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 89 85 b8 00 00 00 48 8d 55 b0 48 8b 85 b8 00 00 00 49 89 d1 4c 8d 05 b8 39 00 00 ba 04 01 00 00 48 89 c1}  //weight: 3, accuracy: Low
        $x_2_2 = {41 b9 40 00 00 00 41 b8 00 30 00 00 48 89 c2 b9 00 00 00 00 48 8b 05 ?? ?? ?? ?? ff d0 48 89 45 ?? 8b 45 ?? 48 63 c8 48 8b 55 ?? 48 8b 45 ?? 49 89 c8 48 89 c1 e8}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CA_2147949807_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CA!MTB"
        threat_id = "2147949807"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {6d 68 71 66 c7 44 24 ?? 64 68 70 6f c7 44 24 ?? 64 78 6a 71 c7 44 24 ?? 69 62 69 71 c7 44 24 ?? 6f 77 71 69 c7 44 24 ?? 6a 68 69 72 c7 44 24 ?? 70 62 63 64 44 88 7c 24}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8d 55 b0 c7 45 ?? ?? ?? ?? ?? 48 8b cf ff 15 ?? ?? ?? ?? 48 8b cf}  //weight: 2, accuracy: Low
        $x_2_3 = {4c 89 65 00 48 0f ba f0 ?? 48 0f ba e8 ?? 48 89 45 ?? ff 15 ?? ?? ?? ?? 8b d8}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LM_2147950653_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LM!MTB"
        threat_id = "2147950653"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {55 53 48 83 ec 38 48 8d ac 24 80 00 00 00 48 89 4d d0 48 89 55 d8 48 c7 45 a8 00 00 00 00 48 8b 45 a8 48 3b 45 d8 73 ?? 48 8b 55 d0 48 8b 45 a8 48 01 d0 0f b6 00 0f b6 c0 48 8b 4d d0 48 8b 55 a8 48 8d 1c 11 89 c1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PAHS_2147952085_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAHS!MTB"
        threat_id = "2147952085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {8b 55 e8 48 8b 45 b8 48 01 d0 0f b6 10 4c 8b 45 f0 8b 45 ec 8d 48 01 89 4d ec 89 c0 4c 01 c0 88 10 83 45 e8 01 8b 45 a4 39 45 e8 72}  //weight: 3, accuracy: High
        $x_2_2 = {48 8d 45 e0 41 b9 00 00 00 00 49 89 c0 ba 82 23 00 00 48 8d 05 28 4b 01 00 48 89 c1 e8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MPX_2147952286_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MPX!MTB"
        threat_id = "2147952286"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 8b c2 49 f7 e0 48 c1 ea 03 48 8d 04 d2 49 8b c8 48 2b c8 0f b6 84 0d ?? ?? ?? ?? 43 30 04 01 49 ff c0 4c 3b c6 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MXS_2147952521_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MXS!MTB"
        threat_id = "2147952521"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {83 e2 1f 0f b6 14 0a 41 30 54 06 fe 41 83 e0 1f 41 0f b6 14 08 41 30 54 06 ?? 89 c2 83 e2 1f 0f b6 14 0a 41 30 14 06 48 83 c0 03 48 3d 8e 00 0a 00 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LMA_2147952617_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LMA!MTB"
        threat_id = "2147952617"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4d 8b c7 49 8b d6 [0-6] 00 49 83 f8 ?? 48 8d 52 01 49 8b cf 49 0f 45 c8 41 ff c1 0f b6 84 0d 18 01 00 00 4c 8d 41 01 30 42 ff 49 63 c1 48 3b c7}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARA_2147952670_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARA!MTB"
        threat_id = "2147952670"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b d3 48 8b cf e8 ?? ?? ?? ?? 4c 8b c0 33 d2 48 8b c3 48 ff c3 48 f7 f6 [0-2] 0c 2a 41 30 08 48 8b cf e8 ?? ?? ?? ?? 48 3b d8 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARA_2147952670_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARA!MTB"
        threat_id = "2147952670"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {80 34 08 cc 48 8b 07 48 83 c1 01 48 8b 57 08 48 29 c2 48 39 d1 72 e9}  //weight: 4, accuracy: High
        $x_4_2 = {41 32 54 05 00 88 14 03 41 0f b6 54 05 00 48 83 c0 01 49 39 c6 75 e9}  //weight: 4, accuracy: High
        $x_4_3 = {80 34 02 53 48 8b 17 48 83 c0 01 4c 8b 6f 08 49 29 d5 4c 39 e8 72 e9}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SRH_2147953772_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SRH!MTB"
        threat_id = "2147953772"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 34 06 31 f2 88 14 0b 48 ff c1 48 89 d8 48 81 f9 ?? 03 00 00 7d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHF_2147953786_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHF!MTB"
        threat_id = "2147953786"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {50 48 f7 d0 48 29 c5 58 48 83 ed ?? 48 8b c6 48 2b c1 50 48 f7 d0 48 29 c7 58 48 83 ef ?? 49 f7 d8 4c 89 84}  //weight: 20, accuracy: Low
        $x_30_2 = {44 0f b6 44 24 ?? 0f b6 44 24 ?? 66 41 c1 e0 ?? 66 44 0b c0 66 44 89 06 48 8b cf 48 8b 07 eb}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_HF_2147954627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.HF!MTB"
        threat_id = "2147954627"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {7b 0a 09 22 73 6c 22 3a 25 64 2c 0a 09 22 6b 6c 22 3a 25 64 0a 7d 00 25 41 50 50 44 41 54 41 25}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_HB_2147954728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.HB!MTB"
        threat_id = "2147954728"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 b8 4c 6f 61 64 4c 69 62 72 48}  //weight: 30, accuracy: High
        $x_10_2 = {48 b8 49 6e 74 65 72 6e 65}  //weight: 10, accuracy: High
        $x_20_3 = {00 64 64 72 65 48 8b cf}  //weight: 20, accuracy: High
        $x_40_4 = {00 00 48 b8 74 65 72 53 65 72 76 65}  //weight: 40, accuracy: High
        $x_60_5 = {2e 64 6c 6c 00 44 6c 6c 52 65 67 69 73 74 65 72 53 65 72 76 65 72}  //weight: 60, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_40_*) and 1 of ($x_30_*) and 1 of ($x_20_*) and 1 of ($x_10_*))) or
            ((1 of ($x_60_*) and 1 of ($x_30_*) and 1 of ($x_10_*))) or
            ((1 of ($x_60_*) and 1 of ($x_30_*) and 1 of ($x_20_*))) or
            ((1 of ($x_60_*) and 1 of ($x_40_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_NPE_2147954748_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NPE!MTB"
        threat_id = "2147954748"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 b8 50 94 99 07 af f5 1d d8}  //weight: 2, accuracy: High
        $x_1_2 = {48 b8 ce b9 79 47 bd e8 34 7f}  //weight: 1, accuracy: High
        $x_1_3 = {48 b8 22 e5 e7 28 67 51 ec 1c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_BB_2147954827_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BB!MTB"
        threat_id = "2147954827"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 44 24 30 48 89 44 24 38 ff 15 ce 14 01 00 48 2b c3 48 3d 60 ea 00 00 72 bb}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_YAH_2147954989_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.YAH!MTB"
        threat_id = "2147954989"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 bb 76 6a 40 83 46 aa bb 5c 48 b9 73 eb aa 92 e7 77 a1 64}  //weight: 1, accuracy: High
        $x_1_2 = "MPI_Init" ascii //weight: 1
        $x_1_3 = "MPI_Wtick" ascii //weight: 1
        $x_1_4 = "msmpi.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_HL_2147955025_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.HL!MTB"
        threat_id = "2147955025"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "52"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {00 4b 00 45 00 52 00 4e 00 45 00 4c 00 33 00 32 00 2e 00 44 00 4c 00 4c 00 00 00 00}  //weight: 1, accuracy: High
        $x_50_2 = {00 4c 6f 61 64 4c 69 62 72 61 72 79 41 00 00 00 00 6f 70 65 6e 00 00 00 00}  //weight: 50, accuracy: High
        $x_1_3 = {00 00 00 2e 64 6c 6c 00 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AC_2147955226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AC!MTB"
        threat_id = "2147955226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 63 c3 45 33 c0 49 3b c1 49 63 d2 45 0f 45 c3 41 ff c2 49 63 c0 ?? ?? ?? ?? 0f b6 0c 38 30 0c 32 49 63 c2 48 3b c3}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AC_2147955226_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AC!MTB"
        threat_id = "2147955226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[+]  Launching shellcode..." ascii //weight: 10
        $x_13_2 = "[+]  realStart called" ascii //weight: 13
        $x_5_3 = "[!] Executing..." ascii //weight: 5
        $x_6_4 = "[!] Copying if necessary..." ascii //weight: 6
        $x_4_5 = "[!] Failed to find a page to execute" ascii //weight: 4
        $x_2_6 = "failed to to lock cleanup mutex" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MK_2147955284_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MK!MTB"
        threat_id = "2147955284"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 b9 55 bc 7a de dd 47 0a 8d 48 ba 8f bc cc 32 a2 61 d0 93 48 31 ca 48 89 90 18 00 00 00 b9 f2 e5 6a 59 81 f1 75 78 fa e7}  //weight: 20, accuracy: High
        $x_15_2 = {65 4c 8b 04 25 58 00 00 00 4f 8b 14 d0 41 89 c0 66 45 33 04 11 66 47 89 84 0a 24 00 00 00 ff c1 49 83 c1 02 05 cb fa ff ff 83 f9 05}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MK_2147955284_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MK!MTB"
        threat_id = "2147955284"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8d 45 80 44 33 44 24 58 44 33 c0 b8 cd cc cc cc 41 f7 e0 c1 ea 02 8d 0c 92 41 8b d0 2b d1 83 c2 08 4c 63 ca}  //weight: 20, accuracy: High
        $x_15_2 = {45 69 c0 6d 4e c6 41 b8 4f ec c4 4e 41 81 c0 39 30 00 00 41 8b c8 c1 e9 10 f7 e1 c1 ea 04 6b c2 34 2b c8 42 0f b6 04 11 88 44 3c 68 48 ff c7 49 3b f9}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MK_2147955284_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MK!MTB"
        threat_id = "2147955284"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 89 44 24 68 48 89 5c 24 70 0f b6 73 08 66 90 40 f6 c6 04 ?? ?? 48 8d 05 16 38 3e 00 bb 21 00 00 00 ?? ?? ?? ?? ?? 48 8b 44 24 68 48 8b 5c 24 70}  //weight: 15, accuracy: Low
        $x_10_2 = {48 89 5c 24 38 48 89 44 24 30 48 8d 05 7b 6a 34 00 ?? ?? ?? ?? ?? 48 89 44 24 18 48 8b 5c 24 30 48 8b 4c 24 38}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MK_2147955284_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MK!MTB"
        threat_id = "2147955284"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 44 24 68 28 48 89 54 c7 44 24 6c 24 30 48 b8 0f 28 4c 24 60 0f 29 4d 20 c7 44 24 78 48 89 44 24 c7 44 24 7c 38 b9 63 73}  //weight: 20, accuracy: High
        $x_15_2 = {0f 29 4d 40 66 89 45 5c c6 45 5e cc c7 85 90 00 00 00 01 04 01 00 66 c7 85 94 00 00 00 04 82 44 89 ad b0 00 00 00 c7 85 b4 00 00 00 4f 00 00 00 c7 85 b8 00 00 00 80}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NQA_2147956724_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NQA!MTB"
        threat_id = "2147956724"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 b8 96 40 44 92 58 dd 59 91}  //weight: 2, accuracy: High
        $x_1_2 = {48 b8 fd 90 fe 3d bd 9c 42 7e}  //weight: 1, accuracy: High
        $x_1_3 = {48 b8 fc c6 3a 88 77 f2 24 bc}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_YYM_2147956761_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.YYM!MTB"
        threat_id = "2147956761"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 03 c0 48 2b c8 42 0f b6 04 21 4b 8d 0c 0e 41 32 41 01 43 88 04 19 48 8b c5 48 f7 e1 48 c1 ea ?? 48 8d 04 52 48 03 c0 48 2b c8 42 0f b6 04 21 41 32 41 02 43 88 04 0f 49 83 c1 05 4a 8d 04 0b 48 3d cd 00 00 00 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXD_2147957358_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXD!MTB"
        threat_id = "2147957358"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 89 f2 48 03 15 ?? ?? ?? ?? 89 d8 c1 f8 ?? ?? ?? ?? 01 c3 83 e3 ?? 29 c3 48 63 db 0f b6 04 1f 30 02}  //weight: 15, accuracy: Low
        $x_5_2 = {48 89 c7 48 8d 15 ?? ?? ?? ?? 48 89 f1 41 ff d4 48 89 c5 48 8d 15 ?? ?? ?? ?? 48 89 f1 41 ff d4 49 89 c4 48 85 ff 0f 94 c0 48 85 ed 0f 94 c2 08 d0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CH_2147957677_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CH!MTB"
        threat_id = "2147957677"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b c2 42 0f b6 0c 10 41 32 08 c0 c9 ?? 41 88 08 ff c2 83 e2 ?? 4d 8d 40 ?? 49 83 e9 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXE_2147958009_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXE!MTB"
        threat_id = "2147958009"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {c6 45 ff 6f 80 75 00 35 80 75 01 36 80 75 02 37 34 ?? 88 45 03 c7 44 24 28 ?? ?? ?? ?? 33 c9 48 89 4c 24 20 4c 8d 4d f7 48 8d 55 ff ff 15}  //weight: 6, accuracy: Low
        $x_4_2 = {c6 44 24 30 69 80 74 24 31 37 80 74 24 32 38 80 74 24 33 39 80 74 24 34 3a 80 74 24 35 3b 80 74 24 36 3c 80 74 24 37 3d 80 74 24 38 3e 80 74 24 39 3f}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHG_2147958258_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHG!MTB"
        threat_id = "2147958258"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 45 10 48 8d 50 01 48 89 55 10 0f b6 00 83 c8 ?? 0f b6 c0 31 45 f8 c7 45 fc}  //weight: 30, accuracy: Low
        $x_20_2 = {48 89 45 b6 48 b8 69 62 72 61 72 79 57 00 48 89 45 bb 48 b8 47 65 74 4d 6f 64 75 6c 48 ba 65 48 61 6e 64 6c 65 41}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKA_2147958293_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKA!MTB"
        threat_id = "2147958293"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 b8 6b 65 72 6e 65 6c 33 32 48 89 45 d3 48 b8 6c 33 32 2e 64 6c 6c 00 48 89 45 d8 48 b8 4b 45 52 4e 45 4c 33 32}  //weight: 20, accuracy: High
        $x_15_2 = {48 89 45 cb c7 45 c0 4e 54 44 4c 66 c7 45 c4 4c 00 c7 45 ba 6e 74 64 6c 66 c7 45 be 6c 00 48 b8 47 65 74 50 72 6f 63 41}  //weight: 15, accuracy: High
        $x_10_3 = "PAGE_EXECUTE_READWRITE" ascii //weight: 10
        $x_5_4 = "[-] No custom DLL specified. Falling back to amsi.dll." ascii //weight: 5
        $x_3_5 = "[+] Default memory protection in target DLL is: %s" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_5_*))) or
            ((1 of ($x_20_*) and 1 of ($x_15_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_XEP_2147958549_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.XEP!MTB"
        threat_id = "2147958549"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 5c 34 40 48 8b 54 24 38 0f b6 db 8a 44 1c 40 43 32 44 34 ?? 42 88 44 32 08 49 ff c6 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AMS_2147958903_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AMS!MTB"
        threat_id = "2147958903"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "46.149.71.230" ascii //weight: 4
        $x_1_2 = "%sdocument_%04d%02d%02d_%02d%02d%02d.pdf" ascii //weight: 1
        $x_1_3 = "OpenProcess" ascii //weight: 1
        $x_1_4 = "VirtualAllocEx" ascii //weight: 1
        $x_1_5 = "VirtualProtect" ascii //weight: 1
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
        $x_1_7 = "CreateRemoteThread" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKB_2147958982_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKB!MTB"
        threat_id = "2147958982"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8d 5a 01 8b c2 48 8d 4d e0 48 03 c8 48 8d 3d ?? ?? ?? ?? 83 e0 03 03 d3 8a 04 07 30 01 80 7c 15 e0 00}  //weight: 20, accuracy: Low
        $x_15_2 = {8b c2 48 8d 4d 98 48 03 c8 ff c2 83 e0 03 8a 04 07 30 01 44 38 74 15 98}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKB_2147958982_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKB!MTB"
        threat_id = "2147958982"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_25_1 = "[+] APIs resolved by hash successfully." ascii //weight: 25
        $x_20_2 = "[-] No custom DLL specified. Falling back to amsi.dll." ascii //weight: 20
        $x_15_3 = "[+] .text section found: %s" ascii //weight: 15
        $x_10_4 = "Writing byte 0x%02X to address %p" ascii //weight: 10
        $x_5_5 = "PAGE_EXECUTE_READWRITE" ascii //weight: 5
        $x_3_6 = "[+] APC write completed" ascii //weight: 3
        $x_2_7 = "[-] Failed to create remote thread: %lu" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NRD_2147959029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NRD!MTB"
        threat_id = "2147959029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "bcryptprimitives.dll" ascii //weight: 1
        $x_1_2 = "cipher.NewCBCDecrypter: IV" ascii //weight: 1
        $x_2_3 = "main.getShellcodeFragment" ascii //weight: 2
        $x_1_4 = "main.getAllShellcodeFragments" ascii //weight: 1
        $x_1_5 = "main.getObfuscatedShellcode" ascii //weight: 1
        $x_1_6 = "main.decodeHexString" ascii //weight: 1
        $x_1_7 = "main.deobfuscateShellcode" ascii //weight: 1
        $x_1_8 = "main.GetNtProtectVirtualMemory" ascii //weight: 1
        $x_1_9 = "main.executeShellcode" ascii //weight: 1
        $x_1_10 = "main.GetNtAllocateVirtualMemory" ascii //weight: 1
        $x_1_11 = "main.decryptString" ascii //weight: 1
        $x_1_12 = "encryptBlockGeneric" ascii //weight: 1
        $x_1_13 = "XORKeyStream" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AMTB_2147959043_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner!AMTB"
        threat_id = "2147959043"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "/fontawesome_tld.woff" ascii //weight: 2
        $x_2_2 = "%sdocument_%04d%02d%02d_%02d%02d%02d.pdf" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NRE_2147959284_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NRE!MTB"
        threat_id = "2147959284"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "bcryptprimitives.dll" ascii //weight: 1
        $x_1_2 = "powrprof.dll" ascii //weight: 1
        $x_1_3 = "Binject/debug" ascii //weight: 1
        $x_1_4 = "Go2bypass/output" ascii //weight: 1
        $x_1_5 = "neBp9wDYVY4Uu1gGlrL+IL4JeZslz+hGEAjBXGAPWak=" ascii //weight: 1
        $x_2_6 = "h1:cIAK2NNf2yafdgpFRNJrgZMwvy61BEVpGoHc2n4/yWs=" ascii //weight: 2
        $x_1_7 = "h1:xHms4gcpe1YE7A3yIllJXP16CMAGuqwO2lX1mTyyRRc=" ascii //weight: 1
        $x_1_8 = "cryptBlocksDecGeneric" ascii //weight: 1
        $x_1_9 = "CodeToShellDncrypt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NRF_2147959564_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NRF!MTB"
        threat_id = "2147959564"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {49 b8 c2 bb cb 4c d8 ac 07 02}  //weight: 2, accuracy: High
        $x_1_2 = {48 bb 58 d0 d4 b2 ac ef ff ff}  //weight: 1, accuracy: High
        $x_1_3 = {48 b8 5c 39 25 4a bd 1e be 17}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NRG_2147959626_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NRG!MTB"
        threat_id = "2147959626"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {31 c0 41 89 c1 4c 8d 05 ?? ?? ?? ?? 31 c0 4c 89 c9 4c 89 ca}  //weight: 1, accuracy: Low
        $x_2_2 = {0f 94 c0 24 01 88 44 24 ?? 8a 44 24 ?? 24 01 48 83 c4 38}  //weight: 2, accuracy: Low
        $x_2_3 = {48 8b 44 24 ?? 8a 4c 24 ?? 32 08 88 08}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NRH_2147959730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NRH!MTB"
        threat_id = "2147959730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 44 10 10 44 03 c6 41 8b f0 c1 c6 05 33 de ff c2 3b ca}  //weight: 1, accuracy: High
        $x_2_2 = {33 de 81 c6 99 79 82 5a 41 8b cf 0f b6 54 0f 10 8b c3 c1 e8 08 33 d0 44 0f b6 ea 45 88 6c 0e 10 03 de c1 c6 07 41 ff c7}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXF_2147959805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXF!MTB"
        threat_id = "2147959805"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {58 1a 9f bf c7 45 ?? de 00 88 f6 c7 45 ?? ?? 8b fa a8 c7 45 ?? 9b 96 8d c3 c7 45 ?? 86 0e 7f d8 c7 45 ?? 97 01 c2 cb}  //weight: 20, accuracy: Low
        $x_10_2 = {41 b8 20 00 00 00 48 8b cb ff 15 ?? ?? ?? ?? 85 c0 74 2f 48 c7 44 24 ?? ?? ?? ?? ?? 45 33 c9 4c 8b c3 c7 44 24 ?? ?? ?? ?? ?? 33 d2 33 c9 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NRK_2147960015_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NRK!MTB"
        threat_id = "2147960015"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 03 f1 48 8b cb 48 33 ce 8b d0 41 0f b6 54 15 10 48 c1 c1 11 48 c1 e9 38 0f b6 c9 33 ca 0f b6 c9}  //weight: 1, accuracy: High
        $x_2_2 = {c1 e1 04 0b c8 43 88 4c 25 10 41 ff c4 45 3b e7}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKC_2147960194_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKC!MTB"
        threat_id = "2147960194"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8b 52 24 4d 01 c9 49 01 c1 41 0f b7 0c 11 41 8b 52 1c 48 8d 0c 88 8b 0c 11 39 d9}  //weight: 20, accuracy: High
        $x_15_2 = {41 89 da 45 31 c9 49 01 c2 41 8b 52 20 41 8b 72 18 48 8d 3c 10 41 39 f1 ?? ?? 46 8b 04 8f 49 01 c0 41 0f b6 10 84 d2}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKC_2147960194_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKC!MTB"
        threat_id = "2147960194"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 89 44 24 78 4d 8d 24 82 45 8b 24 24 49 01 d4 4d 8d 2c 43 45 0f b7 6d 00 4f 8d 2c a9 45 8b 6d 00 49 01 d5 4c 89 6c 24 60}  //weight: 15, accuracy: High
        $x_10_2 = {c7 44 24 1e 3a 5c 77 69 48 ba 6e 64 6f 77 73 5c 73 79 48 89 54 24 22 48 ba 73 74 65 6d 33 32 5c 6e 48 89 54 24 2a 48 ba 74 64 6c 6c 2e 64 6c 6c 48 89 54 24 32}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKD_2147960197_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKD!MTB"
        threat_id = "2147960197"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 c2 83 e2 0f 0f b6 14 13 30 54 03 10 48 83 c0 01 48 39 c8}  //weight: 20, accuracy: High
        $x_5_2 = "own.enc" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKD_2147960197_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKD!MTB"
        threat_id = "2147960197"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "Hi from Red Team Operator" ascii //weight: 15
        $x_10_2 = "RTO: MalDev" ascii //weight: 10
        $x_8_3 = "[+] Shellcode written successfully" ascii //weight: 8
        $x_5_4 = "[+] Injection successful" ascii //weight: 5
        $x_3_5 = "[+] Process handle obtained" ascii //weight: 3
        $x_2_6 = "[+] Remote thread created successfully" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_15_*) and 1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_15_*) and 1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4e 8d 1c 11 49 8b 03 4d 8b 4b 08 49 33 00 4d 33 48 08 4c 09 c8}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 01 0f af c2 88 01 [0-15] 48 83 c1 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8d 95 cd 08 c6 2d 48 39 d0 41 b8 80 01 00 00 b9 45 00 00 00 44 0f 4c c1 46 8b 0c 87 41 f7 d1 41 ff c9 b9 6e 92 e1 7b 44 29 c1 41 d3 c1 41 81 f1 91 6d 1e 84 41 f7 d9 41 d3 c1 49 63 c9}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 69 d0 6d 4e c6 41 44 89 f9 d3 e8 83 e0 0f 42 8a 04 08 41 88 44 10 fc 41 81 c2 39 30 00 00 48 ff c2 41 83 c7 04 44 89 d0 83 fa 08}  //weight: 20, accuracy: High
        $x_10_2 = {41 89 c0 41 c1 c0 05 0f b6 04 11 44 31 c0 48 ff c1 48 81 f9}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 64 00 00 00 00 4c 8d 4d 64 41 b8 40 00 00 00 48 8b 55 28 48 8b 4d 48 ff 15}  //weight: 20, accuracy: High
        $x_10_2 = "MalDevAcademynew" ascii //weight: 10
        $x_5_3 = "reg_payload_rc4_exec.pdb" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 85 70 20 00 00 48 8d 50 01 48 89 95 70 20 00 00 8b 95 7c 20 00 00 8d 4a 01 89 8d 7c 20 00 00 0f b6 08 48 63 c2 88 4c 05 d0}  //weight: 20, accuracy: High
        $x_10_2 = {8b 45 fc 48 63 d0 48 8b 45 10 48 01 d0 0f b6 00 8d 48 fb 8b 45 fc 48 63 d0 48 8b 45 f0 48 01 d0 89 ca 88 10 83 45 fc 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 d8 83 e0 0f 0f b6 04 02 41 30 04 1e 48 83 c3 01 48 81 fb e0 78 0b 00}  //weight: 20, accuracy: High
        $x_10_2 = {c1 e0 18 c1 e2 10 09 f0 09 d0 44 89 da 09 c2 89 c8 83 c1 01 c1 f8 03 83 e8 01 48 98 41 0f b6 04 02 c1 e0 18 31 d0 89 ca 41 33 40 fc 41 89 40 1c 83 e2 07}  //weight: 10, accuracy: High
        $x_5_3 = "_ZL6HijackPKc" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {d1 e8 89 c2 8b 45 ?? 83 e0 01 f7 d8 25 78 3b f6 82 31 d0 89 45 ?? 83 45 ?? 01}  //weight: 20, accuracy: Low
        $x_10_2 = {48 b8 6b 65 72 6e 65 6c 33 32 48 89 45 ?? 48 b8 6c 33 32 2e 64 6c 6c 00 48 89 45 ?? 48 b8 4b 45 52 4e 45 4c 33 32 48 89 45 ?? 48 b8 4c 33 32 2e 44 4c 4c 00 48 89 45}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KK_2147960411_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KK!MTB"
        threat_id = "2147960411"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 55 10 48 8b 45 f8 48 01 d0 0f b6 08 48 8b 45 f8 ba 00 00 00 00 48 f7 75 28 48 8b 45 20 48 01 d0 0f b6 00 41 89 c0 48 8b 55 10 48 8b 45 f8 48 01 d0 44 31 c1 89 ca 88 10 48 83 45 f8 01}  //weight: 20, accuracy: High
        $x_10_2 = "[*] calling shellcode @ %p..." ascii //weight: 10
        $x_5_3 = "[ETW] patched OK" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_BMD_2147960761_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BMD!MTB"
        threat_id = "2147960761"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 01 d0 0f b6 00 89 c1 48 8b 45 f8 ba 00 00 00 00 48 f7 75 f0 48 8d 05 b4 27 00 00 0f ?? ?? 02 31 c1 48 8b 55 10 48 8b 45 f8 48 01 d0 89 ca 88 10}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_BMD_2147960761_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.BMD!MTB"
        threat_id = "2147960761"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 01 d0 44 0f b6 00 48 8b 45 ?? ba ?? ?? ?? ?? 48 f7 75}  //weight: 2, accuracy: Low
        $x_2_2 = {48 01 d0 0f b6 08 48 8b 55 ?? 48 8b 45 ?? 48 01 d0 44 89 c2 31 ca 88 10 48 83 45}  //weight: 2, accuracy: Low
        $x_2_3 = "Decoding Base64 payload (Size: %d)..." ascii //weight: 2
        $x_2_4 = "Setting Persistence (AutoRun)..." ascii //weight: 2
        $x_2_5 = "XOR-ing DLL name string..." ascii //weight: 2
        $x_2_6 = "Deleting associated file: %s" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KLX_2147961057_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KLX!MTB"
        threat_id = "2147961057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {31 14 99 48 ff c3 48 3b d8 72 f5 48 8b 9c 24 b8 00 00 00 48 8d 04 85 00 00 00 00 49 3b c1 73 0b 30 14 01 48 ff c0 49 3b c1 72 f5}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARR_2147961505_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARR!MTB"
        threat_id = "2147961505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 8b c3 49 f7 e1 49 ff c1 48 c1 ea ?? 48 ?? ?? ?? 48 2b c8 [0-5] 43 32 04 ?? 41 88 00 4c 3b ce}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARR_2147961505_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARR!MTB"
        threat_id = "2147961505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {44 8a 04 13 41 80 f0 ?? 44 88 04 01 48 ff c0 48 ff c2 48 39 d7}  //weight: 8, accuracy: Low
        $x_12_2 = {48 ff c7 48 33 ce e8 ?? ?? ?? ?? ?? ?? ?? 49 0f af f5 48 ff cb}  //weight: 12, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARR_2147961505_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARR!MTB"
        threat_id = "2147961505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "InjectShellcodeRemoteProcess failed: %d" ascii //weight: 10
        $x_6_2 = "Shellcode decrypted and written to 0x%p" ascii //weight: 6
        $x_4_3 = "Mod33-ProcEnumShellcodeInjection.pdb" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARR_2147961505_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARR!MTB"
        threat_id = "2147961505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {42 0f b6 84 09 ?? ?? ?? ?? 30 01 48 8d 49 01 49 83 e8 01 75}  //weight: 11, accuracy: Low
        $x_6_2 = {88 0f 32 45 fe 88 03 0f b6 44 24 21 32 45 ff 88 43 ?? 0f b6 44 24 22 32 45 ?? 88 43 02 0f b6 44 24 23 32 45 ?? 88 43 03 0f b6 44 24 24}  //weight: 6, accuracy: Low
        $x_3_3 = {44 32 c0 41 0f b6 c0 44 89 44 24 68 c0 e8 ?? 0f b6 c0 6b c8 ?? 41 0f b6 c0 02 c0 32 c8 41 0f b6 c5 c0 e8 ?? 0f b6 c0 44 6b f8}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARR_2147961505_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARR!MTB"
        threat_id = "2147961505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 0f b6 0b 41 8b c2 49 ff c3 48 33 c8 c1 e8 ?? 0f b6 d1 44 8b 14 96 44 33 d0 48 83 eb}  //weight: 5, accuracy: Low
        $x_6_2 = "cmd ::= CREATE STREAM not_exists_opt stream_name stream_options INTO" ascii //weight: 6
        $x_4_3 = "vgId:%d, suid:%llu failed to add to uid list cache, due to payload length %d greater than threshold %d" ascii //weight: 4
        $x_3_4 = "tdb/btree-encode-cell: encode payload failed with ret: %d." ascii //weight: 3
        $x_2_5 = "tdb/btree-decode-payload: leaf page with non-null pVal" ascii //weight: 2
        $x_8_6 = "CTG:%p db is dropping, dbId:0x%llx" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NSG_2147961601_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NSG!MTB"
        threat_id = "2147961601"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 b8 60 17 74 50 71 78 53 ac ?? ?? ?? ?? ?? ?? ?? 48 b8 58 22 60 3f 98 c8 78 35}  //weight: 2, accuracy: Low
        $x_1_2 = {48 b8 e9 53 14 6a 34 70 a0 c0 ?? ?? ?? ?? ?? ?? ?? 48 b8 b0 fc e9 1c c3 c6 57 c6}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHI_2147961655_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHI!MTB"
        threat_id = "2147961655"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Global\\MainProgramMutex" ascii //weight: 10
        $x_20_2 = "Global\\GuardianMutex" ascii //weight: 20
        $x_30_3 = "ExecuteShellcode" ascii //weight: 30
        $x_40_4 = "schtasks /Create /TN \"SystemService\" /TR \"\\\"%s\\\"\" /SC ONLOGON /RL HIGHEST /RU \"%s\" /F" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHE_2147962202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHE!MTB"
        threat_id = "2147962202"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "xor_data.dat" ascii //weight: 20
        $x_30_2 = {4d 8d 04 39 49 8b ?? 49 [0-6] 49 [0-6] 49 [0-10] 48 ?? ?? ?? 48 ?? ?? ?? 48 2b c8 [0-3] 0f b6 [0-3] 43 32 04 ?? 41 88 00 4c 3b}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHJ_2147962203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHJ!MTB"
        threat_id = "2147962203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {73 73 76 61 67 65 6e 74 5f [0-10] 5f 78 6f 72}  //weight: 20, accuracy: Low
        $x_30_2 = {8d 04 19 49 8b [0-8] f7 e1 ?? ?? ?? 48 ?? ?? ?? 48 [0-6] 48 ?? ?? 48 2b ?? 0f b6 44 ?? 30 43 32 04 ?? 41 88 00}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_GPP_2147962296_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.GPP!MTB"
        threat_id = "2147962296"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "//thegioiphongthuythanhlien.com/wp-content/plugins" ascii //weight: 1
        $x_1_2 = "\\shellcode64\\x64\\Release\\shellcode64.pdb" ascii //weight: 1
        $x_1_3 = "C:\\INTERNAL\\REMOTE.EXE" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NTB_2147962391_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NTB!MTB"
        threat_id = "2147962391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 b8 3f b5 31 5b c4 f3 68 17 48 89 87 e7 ae 03 00 48 b8 91 bf 74 0f 42 5b bb 36 48 89 87 ef ae 03 00}  //weight: 2, accuracy: High
        $x_1_2 = {48 b8 21 c7 a1 7a 6d f2 16 dc 48 89 87 1f af 03 00 48 b8 0f 01 bb a6 91 48 47 cc 48 89 87 27 af 03 00 48 b8 e2 95 3f 8e e5 40 a5 99}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHK_2147962734_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHK!MTB"
        threat_id = "2147962734"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {62 79 70 61 73 73 2d 61 67 65 6e 74 5f 32 5c 77 6f 72 6b 73 70 61 63 65 5c 73 73 76 61 67 65 6e 74 5f [0-28] 5f 78 6f 72 5f ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 5c 64 65 70 6c 6f 79}  //weight: 30, accuracy: Low
        $x_20_2 = "xor_data.dat" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LMU_2147963161_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LMU!MTB"
        threat_id = "2147963161"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] sysZwAllocateVirtualMemory executed" ascii //weight: 1
        $x_2_2 = "[+] sysNtProtectVirtualMemory executed" ascii //weight: 2
        $x_3_3 = "[+] sysNtCreateThreadEx executed" ascii //weight: 3
        $x_4_4 = "] Failed in sysNtWaitForSingleObject (%u)" ascii //weight: 4
        $x_5_5 = "[+] sysNtWaitForSingleObject executed" ascii //weight: 5
        $x_6_6 = "[+] Finished" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKE_2147963261_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKE!MTB"
        threat_id = "2147963261"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {eb 27 5b 53 5f b0 ?? fc ae 75 fd 57 59 53 5e 8a 06 30 07 48 ff c7 48 ff c6 66 81 3f ?? ?? 74 07 80 3e}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXG_2147963537_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXG!MTB"
        threat_id = "2147963537"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {41 b8 ff ff 0f 00 b8 81 80 80 80 41 f7 e9 41 03 d1 c1 fa 07 8b ca c1 e9 1f 03 d1 69 ca ff 00 00 00 44 2b c9 48 8b cb}  //weight: 15, accuracy: High
        $x_5_2 = {48 8d 4d 90 4c 89 7d c8 0f 11 45 90 4c 89 7d d0 0f 11 45 a0 4c 89 7d d8 0f 11 45 b0 4c 89 7d e0 4c 89 7d e8 4c 89 7d f0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHA_2147963628_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHA!MTB"
        threat_id = "2147963628"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 98 8b 8c 24 ?? ?? 00 00 89 8c 84 ?? ?? 00 00 8b 84 24 ?? 12 00 00 ff c0 48 98 8b 8c 24}  //weight: 20, accuracy: Low
        $x_30_2 = {83 f8 10 7d ?? 8b 84 24 ?? ?? 00 00 ?? c0 [0-7] 8b 8c 24 ?? ?? 00 00 03 c1 35 ?? ?? ?? ?? 8b 8c 24 ?? ?? 00 00 48 63 c9 48 6b c9 40 48 8d 8c 0c ?? ?? 00 00 8b 94 24 ?? ?? 00 00 48 63 d2 89 04 91 eb}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LMD_2147963646_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LMD!MTB"
        threat_id = "2147963646"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f be c9 4d 8d 49 01 33 d1 8b ca d1 ea 41 23 cd f7 d9 81 e1 20 83 b8 ed 33 ca 8b d1 d1 e9 41 23 d5 f7 da}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 50 05 0f b6 48 04 c1 e2 08 0b d1 41 89 13 e9 ?? ?? ?? ?? 80 f9 e9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXH_2147963707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXH!MTB"
        threat_id = "2147963707"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Press <Enter> To Execute The Payload" ascii //weight: 10
        $x_5_2 = "Executing 'syscall' instruction Of Address : 0x%p" ascii //weight: 5
        $x_2_3 = "[+] Syscall Number Of NtAllocateVirtualMemory Is : 0x%0.2X" ascii //weight: 2
        $x_2_4 = "Press <Enter> To Quit" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKF_2147963804_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKF!MTB"
        threat_id = "2147963804"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {66 c7 01 48 b8 44 88 41 02 88 41 03 49 8b c0 48 c1 e8 10 88 41 04 49 8b c0}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_MKF_2147963804_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.MKF!MTB"
        threat_id = "2147963804"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {8b 01 0d 20 20 20 20 3d 2e 74 65 78 ?? ?? 41 ff c0 48 ff c2 48 83 c1 28 49 3b d1}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXI_2147964119_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXI!MTB"
        threat_id = "2147964119"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {83 7c 24 5c 10 7c ?? eb ?? 48 8b 44 24 78 48 63 4c 24 5c 8a 04 08 48 63 4c 24 5c 88 84 0c 80 00 00 00 8b 44 24 5c 83 c0 01 89 44 24 5c eb}  //weight: 30, accuracy: Low
        $x_10_2 = {48 83 c2 10 48 8b 0d ?? ?? ?? ?? 4c 8d 5c 24 60 45 31 c9 4c 89 54 24 20 c7 44 24 28 10 00 00 00 48 89 44 24 30 c7 44 24 38 80 00 00 00 4c 89 5c 24 40 c7 44 24 48 01 00 00 00 e8 ?? ?? ?? ?? 48 8b 44 24 68 8b 4c 24 60 c6 04 08 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PAHO_2147964428_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAHO!MTB"
        threat_id = "2147964428"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "BCryptDecrypt[1] Failed With Error: 0x%0.8X" ascii //weight: 1
        $x_1_2 = "VirtualAllocEx failed" ascii //weight: 1
        $x_5_3 = "Shellcode size after decryption" ascii //weight: 5
        $x_5_4 = "Executing shellcode" ascii //weight: 5
        $x_2_5 = {48 8b 45 10 48 89 45 e0 8b 45 18 89 45 e8 48 8b 45 20 48 89 45 f0 48 8b 45 28 48 89 45 f8 48 8d 45 d0 48 89 c1 e8 ?? ?? ?? ?? 85 c0 75 07}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_2_*) and 2 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_PAHP_2147964429_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAHP!MTB"
        threat_id = "2147964429"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {0f be 04 17 48 ff c2 03 c3 69 c8 01 01 00 00 8b d9 c1 eb 06 33 d9 49 3b d0 75}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PAB_2147964436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAB!MTB"
        threat_id = "2147964436"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c7 45 18 a4 94 42 1b c7 45 1c 8f bd 39 bc c7 45 20 bc e5 d1 7e c7 45 24 ae 38 c4 49 c7 45 28 3e 94 26 b4 c7 45 2c 78 c1 e2 ef c7 45 30 c0 b2 35 4a c7 45 34 13 e0 18 2d c7 45 38 4d 9c c6 0e c7 45 3c e2 ca 2e ef c7 45 40 3e 5e 2a b0 c7 45 44 76 c8 02 02 48 8d 4c 24 30 [0-255] 41 b8 40 00 00 00 ff 15 e8 1c 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AVD_2147964605_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AVD!MTB"
        threat_id = "2147964605"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {69 c9 3f 00 01 00 48 8d 52 ?? 0f b6 c0 03 c8 0f b6 02 84 c0 75}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXJ_2147964608_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXJ!MTB"
        threat_id = "2147964608"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 89 f0 49 f7 e5 48 d1 ea 8d 04 52 44 89 f2 29 c2 4c 89 f9 e8 ?? ?? ?? ?? 0f b6 00 42 30 04 33 49 ff c6 4c 39 f6 75}  //weight: 20, accuracy: Low
        $x_10_2 = {4c 31 ca 49 0f af d4 0f b6 f7 48 31 d6 49 0f af f4 44 0f b6 f0 49 31 f6 4d 0f af f4 49 31 ce 4d 0f af f4 48 8b 85 ?? ?? ?? ?? 4c 21 f0 48 8d 34 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXK_2147965213_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXK!MTB"
        threat_id = "2147965213"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {68 04 01 00 00 50 e8 ?? ?? ?? ?? 8b 3d ?? ?? ?? ?? 8d 85 f0 fc ff ff 83 c4 18 68 ?? ?? ?? ?? 50 ff d7 8d 85 f0 fc ff ff 50 ff 15}  //weight: 30, accuracy: Low
        $x_10_2 = {c6 45 fc 13 8b 85 ?? fd ff ff ff 36 50 8b 08 ff 51 2c 89 85 ?? fd ff ff 83 c9 ff c6 45 fc 01 f0 0f c1 4e ?? 49 75 37}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NVA_2147967342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NVA!MTB"
        threat_id = "2147967342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {83 f0 71 66 89 84 24}  //weight: 1, accuracy: High
        $x_1_2 = {83 f0 44 66 89 84 24}  //weight: 1, accuracy: High
        $x_2_3 = {35 c0 00 00 00 66 89 44 24 ?? 8b 44 24 2c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NVC_2147967420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NVC!MTB"
        threat_id = "2147967420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {83 f0 71 66 89 84 24}  //weight: 1, accuracy: High
        $x_1_2 = {0f b6 04 01 0f b6 4c 24 ?? 31 c8 48 63 8c 24}  //weight: 1, accuracy: Low
        $x_2_3 = {0f b6 4c 24 ?? 31 c8 48 63 4c 24}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXM_2147967929_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXM!MTB"
        threat_id = "2147967929"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 8b d4 48 8b ce ff 15 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 41 b9 00 10 00 00 48 89 44 24 40 4d 8b c6 48 8b 05 ?? ?? ?? ?? 49 8b d4 48 89 45 87 48 8b ce 48 8b 05 ?? ?? ?? ?? 48 89 45 8f 4c 89 6d 9f 48 c7 45 a7 01 00 00 00 48 c7 45 b7 01 00 00 00 4c 89 65 97 4c 89 6d af 4c 89 6c 24 20 ff 15}  //weight: 20, accuracy: Low
        $x_10_2 = "Usage: dll_path [process_name]" ascii //weight: 10
        $x_5_3 = "Injector-x64" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AHH_2147969393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AHH!MTB"
        threat_id = "2147969393"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {31 c0 48 39 c2 74 ?? 44 8a 0c 01 41 80 f1 7a 45 88 0c 00 48 ff c0 eb}  //weight: 30, accuracy: Low
        $x_20_2 = "xml_loader.dll" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ASRU_2147969395_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ASRU!MTB"
        threat_id = "2147969395"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 44 24 60 ff c0 89 44 24 60 83 7c 24 60 25 7d 27 48 63 44 24 60 8b 4c 24 60 83 c1 07 6b c9 0b 0f be 84 04 ?? ?? ?? ?? 33 c1 48 63 4c 24 60}  //weight: 5, accuracy: Low
        $x_5_2 = {8b 04 24 0f b6 c8 8b 04 24 d3 e0 89 44 24 04 8b 04 24 0f b6 c8 8b 44 24 04 d3 e0 89 44 24 08 8b 44 24 04 8b 4c 24 08 03 c8 8b c1 89 44 24 0c 8b 44 24 0c 48 83 c4 18}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXO_2147969441_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXO!MTB"
        threat_id = "2147969441"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {47 0f b7 2c 7b 41 8d 7d bf 44 89 eb 83 cb 20 66 83 ff 1a 41 0f 43 dd 89 ef c1 e7 05 01 ef 44 0f b6 eb 41 01 fd 0f b6 ef 44 01 ed 41 c1 e5 05 44 01 ed 49 ff c7 4d 39 fe}  //weight: 30, accuracy: High
        $x_20_2 = {49 89 cc 49 c1 fc 20 48 c1 f9 1f 31 d2 41 89 d9 41 83 e9 01 44 0f 42 ca 48 01 e1 48 81 c1 e0 05 00 00 41 01 c0 b8 f7 07 00 00 44 29 c0 41 39 c1 41 0f 42 c1 4c 8d 04 45 02 00 00 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AD_2147969801_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AD!MTB"
        threat_id = "2147969801"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8a 26 48 31 c9 48 ff c1 39 3c 0e 74 ?? 88 e3 32 1c 0e 88 5c 15 00 48 ff c1 48 ff c2 38 c1}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AD_2147969801_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AD!MTB"
        threat_id = "2147969801"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {f3 0f 6f 04 01 66 0f 6f ce 0f 57 c8 f3 0f 7f 0c 01 f3 0f 6f 44 01 10 66 0f 6f ce 0f 57 c8 f3 0f 7f 4c 01 10 f3 0f 6f 44 01 20 66 0f 6f ce 0f 57 c8 f3 0f 7f 4c 01 20 f3 0f 6f 44 01 30 0f 57 c6 f3 0f 7f 44 01 30 48 83 c1 40 48 81 f9 00 b8 04 00 7c ad 48 8d 0d 4e 1e 00 00}  //weight: 6, accuracy: High
        $x_2_2 = "[+] Decrypted" ascii //weight: 2
        $x_2_3 = "[INFO] Initialize All Syscalls Structure" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXL_2147970229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXL!MTB"
        threat_id = "2147970229"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "54"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {81 c2 f4 ad bb 7d 81 f2 6c 00 43 42 89 d0 c1 e8 12 31 d0 05 14 58 00 00 0f b7 c0 48 01 c8}  //weight: 30, accuracy: High
        $x_20_2 = {81 f1 d6 fd 60 d3 44 0f b6 48 0c 8a 50 0d 8a 40 0e 80 f2 2c 0f b6 d2 c1 e2 08 41 81 f1 db 00 00 00}  //weight: 20, accuracy: High
        $x_2_3 = "update_loader" ascii //weight: 2
        $x_2_4 = "update.dat" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PAHK_2147970460_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAHK!MTB"
        threat_id = "2147970460"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {43 8d 4c 09 07 44 0f b6 c9 01 d1 30 0c 06 48 ff c0 4c 39 c0 72}  //weight: 5, accuracy: High
        $x_1_2 = "PrintCookie" ascii //weight: 1
        $x_1_3 = "on_decrypt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXP_2147970906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXP!MTB"
        threat_id = "2147970906"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "65"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b9 e8 03 00 00 ff 15 ?? ?? ?? ?? ff c3 83 fb 3c 7f 2e ff 15 ?? ?? ?? ?? 89 85 90 08 00 00 83 f8 ff 74 dd}  //weight: 10, accuracy: Low
        $x_5_2 = {48 8b 4c 24 68 48 8d 44 24 70 48 89 44 24 28 41 b9 01 00 00 00 45 33 c0 c7 44 24 20 01 00 00 00 ba 00 00 00 02 ff 15}  //weight: 5, accuracy: High
        $x_30_3 = "rundll32 \"%s\",LoadPayload" ascii //weight: 30
        $x_20_4 = "GHOSTFORGE_DCFG" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AZSR_2147971025_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AZSR!MTB"
        threat_id = "2147971025"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {55 48 89 e5 48 83 ec 60 48 89 4d 10 48 89 55 18 48 8b 45 18 41 b9 40 00 00 00 41 b8 00 30 00 00 48 89 c2 b9 00 00 00 00 48 8b 05 dd da 00 00 ff d0}  //weight: 1, accuracy: High
        $x_1_2 = {46 65 74 63 68 69 6e 67 20 49 6d 61 67 65 20 66 72 6f 6d 20 64 69 73 6b 20 66 72 6f 6d 20 67 68 30 73 74 [0-4] 2e 6a 70 65 67}  //weight: 1, accuracy: Low
        $x_1_3 = "Payload size to extract from file: %ld bytes" ascii //weight: 1
        $x_1_4 = "Executing payload" ascii //weight: 1
        $x_1_5 = "Writing Payload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_CAT_2147971621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.CAT!MTB"
        threat_id = "2147971621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = ".exe /namespace:\\\\root\\Microsoft\\Windows\\Defender path MSFT_MpPreference call Add ExclusionPath=" ascii //weight: 5
        $x_5_2 = "ksii33-56503.portmap.host" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ARAX_2147971865_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ARAX!MTB"
        threat_id = "2147971865"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 44 24 78 45 31 c9 45 31 c0 31 d2 48 89 44 24 28 48 8b 4c 24 48 48 89 ?? 24 20 ff 15}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PAHQ_2147971907_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAHQ!MTB"
        threat_id = "2147971907"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8a 04 08 34 5a 88 01 49 03 cd 49 2b fd 75}  //weight: 5, accuracy: High
        $x_2_2 = {80 30 7a 49 03 c5 49 2b cd 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LRH_2147972420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LRH!MTB"
        threat_id = "2147972420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 04 33 48 8b 4b 10 49 ff c3 41 88 44 0b ff 4c 3b df}  //weight: 20, accuracy: High
        $x_10_2 = {41 0f b6 0c 2a 4c 8b 43 10 49 ff c2 b8 ef 23 b8 8f f7 e9 03 d1 c1 fa 08 8b c2 c1 e8 1f 03 d0 b8 cd cc cc cc 69 d2 c8 01 00 00 2b ca 41 f7 e3 80 c1 36 42 30 0c 06 c1 ea 03 8d 0c 92 03 c9 44 3b d9 4d 0f 44 d4 41 ff c3 48 ff c6}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SXQ_2147972730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SXQ!MTB"
        threat_id = "2147972730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[+] Shellcode is loaded successfully: %p" ascii //weight: 30
        $x_20_2 = "[*] Shellcode execution completed." ascii //weight: 20
        $x_5_3 = "[-] VirtualAlloc Failed, Error Code: %lu" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_PAHT_2147972980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.PAHT!MTB"
        threat_id = "2147972980"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b c2 ff c2 48 8d 0c 18 83 e0 03 8a 44 ?? ?? 30 01 3b 95 ?? ?? ?? ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_KKA_2147973752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.KKA!MTB"
        threat_id = "2147973752"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8d 14 08 30 54 0f 01 48 ff c1 48 39 ce}  //weight: 20, accuracy: High
        $x_10_2 = {41 89 c0 41 c1 c0 05 0f b6 04 11 44 31 c0 48 ff c1 48 81 f9}  //weight: 10, accuracy: High
        $x_5_3 = {44 0f b7 74 5e 08 44 89 f5 c1 ed 0c 41 81 e6 ff 0f 00 00 83 fd 03}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_YYI_2147974478_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.YYI!MTB"
        threat_id = "2147974478"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 33 c4 48 89 85 ?? ?? ?? ?? 8b d9 48 8d 4c 24 ?? ff 15 40 7e 00 00 48 8d 54 24 ?? c7 44 24 ?? 10 00 00 00 48 8d 4d ?? ff 15 ?? ?? ?? ?? bf 04 01 00 00 48 8d 54 24 ?? 48 8d 4d ?? 89 7c 24 ?? ff 15 ?? ?? ?? ?? 8b d7 48 8d 8d ?? ?? ?? ?? ff 15}  //weight: 5, accuracy: Low
        $x_5_2 = {44 8b cb 8b d7 41 b8 00 30 00 00 33 c9 ff 15}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AFYB_2147974753_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AFYB!MTB"
        threat_id = "2147974753"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff c0 89 85 ?? ?? 00 00 48 63 85 ?? ?? 00 00 48 3b 85 ?? ?? 00 00 73 ?? 48 63 85 ?? ?? 00 00 48 8b 8d ?? ?? 00 00 0f b6 04 01 89 85 ?? ?? 00 00 8b 8d ?? ?? 00 00 83 c1 05 8b c1 99 f7 bd ?? ?? 00 00 8b c2 48 98 48 8b 8d ?? ?? 00 00 0f be 04 01 8b 8d ?? ?? 00 00 33 c8 8b c1 48 63 8d ?? ?? 00 00 48 8b 95 ?? ?? 00 00 88 04 0a eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_ABHS_2147975145_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.ABHS!MTB"
        threat_id = "2147975145"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b c1 83 e0 0f 8a 44 04 14 30 04 11 41 81 f9 20 03 00 00 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AE_2147975869_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AE!MTB"
        threat_id = "2147975869"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f 10 4c 01 ?? 0f 57 c8 0f 11 4c 01 ?? 48 83 c0 10 48 3d}  //weight: 10, accuracy: Low
        $x_6_2 = {52 0a 00 00 48 8b 0d 8d b3 01 00 48 8b 05}  //weight: 6, accuracy: High
        $x_4_3 = "juavte.dll" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AE_2147975869_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AE!MTB"
        threat_id = "2147975869"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {48 89 f2 44 0f b6 44 0c 40 48 89 ce 41 83 f8 2f 74 0c 48 89 d6 41 83 f8 5c 75 03 48 89 ce 48 ff c1 48 39 c8 75 da}  //weight: 6, accuracy: High
        $x_6_2 = {b9 f4 01 00 00 41 ff d6 48 c7 44 24 30 00 00 00 00 c7 44 24 28 00 00 00 00 c7 44 24 20 03 00 00 00 48 89 f1 ba 00 00 00 80 41 b8 01 00 00 00 45 31 c9 41 ff d7 48 89 c3 48 ff c0 48 83 f8 01 77 06 ff cf 75 bb}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AA_2147977753_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AA!MTB"
        threat_id = "2147977753"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f3 0f 7e 44 04 20 0f 57 c8 66 0f d6 8c 30 ?? ?? ?? ?? 83 c0 08 3b c2 72}  //weight: 5, accuracy: Low
        $x_15_2 = {8a 4c 04 20 30 8c 30 ?? ?? ?? ?? 40 3b c3 72}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AA_2147977753_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AA!MTB"
        threat_id = "2147977753"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {f3 41 0f 6f 04 01 66 0f 6f ca 0f 57 c8 f3 42 0f 7f 0c 00 8d 42 ?? f3 41 0f 6f 04 01 66 0f 6f ca 0f 57 c8 f3 42 0f 7f 0c 00 83 c2}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AA_2147977753_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AA!MTB"
        threat_id = "2147977753"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {41 8b c8 c1 e9 ?? f7 e1 c1 ea ?? 6b c2 34 2b c8 42 0f b6 04 11 88 44 3c ?? 48 ff c7 49 3b f9}  //weight: 12, accuracy: Low
        $x_8_2 = {44 33 44 24 ?? 44 33 c0 b8 ?? ?? ?? ?? 41 f7 e0 c1 ea ?? 8d 0c 92 41 8b d0 2b d1 83 c2 ?? 4c 63 ca 85 d2}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AA_2147977753_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AA!MTB"
        threat_id = "2147977753"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4f 8b 14 d0 41 89 c0 66 45 33 04 0b 66 47 89 84 1a ?? ?? ?? ?? ff c2 49 83 c3 02 05 ?? ?? ?? ?? 83 fa 03 76}  //weight: 10, accuracy: Low
        $x_6_2 = "sispocrimslolespurd" ascii //weight: 6
        $x_4_3 = "7xistob623afup0h5yhak222yahaucikcm3qby6msmuy2ucxq4viawa7jb4w55mgynqswqmcf61s" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LR_2147978825_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LR!MTB"
        threat_id = "2147978825"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Chrome DecryptData calling..." ascii //weight: 1
        $x_2_2 = "Chrome DecryptData hr=0x%08X comErr=%u" ascii //weight: 2
        $x_3_3 = "cex_payload.bin" ascii //weight: 3
        $x_4_4 = "cex_dll_loaded.txt" ascii //weight: 4
        $x_5_5 = "DLL_PROCESS_ATTACH" ascii //weight: 5
        $x_6_6 = "=== DLL_PROCESS_ATTACH ===" ascii //weight: 6
        $x_7_7 = "PayloadEntry" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_LR_2147978825_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.LR!MTB"
        threat_id = "2147978825"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] Shellcode decrypted (%zu bytes)" ascii //weight: 1
        $x_2_2 = "[-] shellcode injection failed, exiting..." ascii //weight: 2
        $x_3_3 = "[+] shellcode injection was successful" ascii //weight: 3
        $x_4_4 = "[+] Found process '%s' with PID: %lu" ascii //weight: 4
        $x_5_5 = "[+] [0x%p] [RW-] allocated a buffer with PAGE_READWRITE [RW-] permissions" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_NP_2147979492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.NP!MTB"
        threat_id = "2147979492"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "ShellcodeMain" ascii //weight: 2
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_2_3 = "schtasks /create /tn \"WindowsUpdateTask" ascii //weight: 2
        $x_1_4 = "winsvc" ascii //weight: 1
        $x_2_5 = "WinExec" ascii //weight: 2
        $x_1_6 = "NtWriteVirtualMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ShellcodeRunner_AF_2147979677_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AF!MTB"
        threat_id = "2147979677"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {48 8b 1b 4c 39 f3 74 76 4c 8b 7b 50 4d 85 ff 74 ef 0f b7 73 48 48 85 f6 74 e6 48 89 f9 e8 ?? 24 00 00 d1 ee 48 39 f0 75 d7}  //weight: 6, accuracy: Low
        $x_1_2 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" wide //weight: 1
        $x_1_3 = "Sleep" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SJ_2147980794_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SJ!MTB"
        threat_id = "2147980794"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[net7] read payload failed" ascii //weight: 1
        $x_1_2 = "C:\\jvp.dat" ascii //weight: 1
        $x_1_3 = "PAYLOAD" ascii //weight: 1
        $x_2_4 = "%sjvld_pay.log" ascii //weight: 2
        $x_4_5 = "Global\\JvLdMtx8x" ascii //weight: 4
        $x_1_6 = "[net7] xor applied, magic=%04x" ascii //weight: 1
        $x_1_7 = "[net7] open payload log FAILED %lu" ascii //weight: 1
        $x_1_8 = "[net7] CreateThread FAILED %lu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SL_2147980859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SL!MTB"
        threat_id = "2147980859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%sself.log" ascii //weight: 1
        $x_2_2 = "%smsvc.dat" ascii //weight: 2
        $x_2_3 = "Global\\NetSvcMtx203d" ascii //weight: 2
        $x_1_4 = "[net5] another instance running, exit" ascii //weight: 1
        $x_1_5 = "[net5] read payload failed" ascii //weight: 1
        $x_1_6 = "[net5] decrypted %lu, magic=%04x" ascii //weight: 1
        $x_1_7 = "[net5] NOT a PE after decrypt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_YBA_2147981382_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.YBA!MTB"
        threat_id = "2147981382"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c7 40 c0 50 5c 5d 55 c7 40 c4 5a 54 1d 5f 66 c7 40 c8 5c 54}  //weight: 5, accuracy: High
        $x_5_2 = {34 33 44 0f b6 c8 48 8b 4b 10 48 8b 53 18 48 3b ca 73 ?? 48 8d 41 01 48 89 43 10 48 8b c3 48 83 fa 07 76 03 48 8b 03 66 44 89 0c 48}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AT_2147981425_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AT!MTB"
        threat_id = "2147981425"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_14_1 = {8d 0c d2 03 c9 2b c1 48 63 c8 b8 ?? ?? ?? ?? 44 32 04 29 41 d0 c0 45 0f b6 c0 41 f7 e0 41 8b c0 c1 ea}  //weight: 14, accuracy: Low
        $x_6_2 = {0f b7 09 8b d0 c1 ca ?? 41 ff c1 03 d1 41 8b c9 49 03 c8 33 c2 80 39}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AV_2147981550_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AV!MTB"
        threat_id = "2147981550"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 c2 48 c1 e2 ?? 48 31 c2 48 89 d0 48 c1 e8 07 48 31 c2 48 89 d0 48 c1 e0 ?? 48 31 d0 89 ca ff c1 41 30 04 10}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_SV_2147981551_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.SV!MTB"
        threat_id = "2147981551"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 44 24 20 4c 8d 44 24 48 48 89 54 24 40 48 8d 54 24 40 e8}  //weight: 10, accuracy: High
        $x_10_2 = {0f b6 14 01 66 89 14 47 48 ff c0 48 83 f8 ?? 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_YBK_2147982901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.YBK!MTB"
        threat_id = "2147982901"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 f7 f9 41 8a 04 10 42 30 04 19 49 ff c3 4c 3b 5c 24 20 b8 ?? ?? ?? ?? 0f 44 c6 48}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AU_2147983035_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AU!MTB"
        threat_id = "2147983035"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {49 33 f8 49 0f af f9 4c 8b d7 49 c1 ea ?? 49 31 fa c1 e1 ?? 80 f1 ?? 49 8b fa 48 d3 ef 42 30 3c 1e 49 ff c3 4d 39 e3}  //weight: 6, accuracy: Low
        $x_4_2 = "other land at great right good their was me ask you" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_TV_2147984048_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.TV!MTB"
        threat_id = "2147984048"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {44 89 c8 41 83 c1 ?? 4d 31 02 49 83 c2 ?? 44 39 ca 73 ?? 39 d0 73 ?? 80 34 01 ?? 48 ff c0 eb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ShellcodeRunner_AZ_2147985266_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ShellcodeRunner.AZ!MTB"
        threat_id = "2147985266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {89 c1 c1 e9 ?? 41 32 0c 12 41 88 0c 11 48 83 c2 ?? 4c 39 c2 75}  //weight: 11, accuracy: Low
        $x_9_2 = {0f b6 c0 0f b6 44 04 ?? 30 01 48 83 c1 ?? 49 39 c9 75}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

