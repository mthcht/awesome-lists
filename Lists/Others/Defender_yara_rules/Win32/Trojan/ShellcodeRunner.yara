rule Trojan_Win32_ShellcodeRunner_AB_2147900825_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AB!MTB"
        threat_id = "2147900825"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {8a 04 17 8a 0c 37 88 04 37 46 88 0c 17 4a 3b f2 7c ee 85 db 74 26 ba 05 00 00 00 8b cf 2b d7 8d 04 0a 25 1f 00 00 80 79 05 48 83 c8 e0 40 8a 80 64 2e [0-2] 30 01 41 83 eb 01 75 e3}  //weight: 6, accuracy: Low
        $x_6_2 = "Qby2RSGkGIHumNrDlbt1OEHV3y2dVh5b" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_CCIA_2147906086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.CCIA!MTB"
        threat_id = "2147906086"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {01 c0 01 d0 29 c1 89 ca 0f b6 44 15 ?? 31 f0 89 c2}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_EK_2147906189_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.EK!MTB"
        threat_id = "2147906189"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8a 84 35 d0 fd ff ff 88 8c 35 d0 fd ff ff 0f b6 c8 88 84 3d d0 fd ff ff 0f b6 84 35 d0 fd ff ff 03 c8 0f b6 c1 8b 8d d8 fe ff ff 0f b6 84 05 d0 fd ff ff 32 44 13 08 88 04 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_RP_2147907151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.RP!MTB"
        threat_id = "2147907151"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "hanshouwork_default_aspx" ascii //weight: 1
        $x_1_2 = "hanshouwork_listsview_aspx" ascii //weight: 1
        $x_1_3 = "App_global.asax.nvqtah6k" ascii //weight: 1
        $x_1_4 = "Create_ASP_hanshouwork_default_aspx" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_CO_2147907991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.CO!MTB"
        threat_id = "2147907991"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {46 8a 84 35 ?? ?? ff ff 88 8c 35 ?? ?? ff ff 0f b6 c8 88 84 3d ?? ?? ff ff 0f b6 84 35 ?? ?? ff ff 03 c8 0f b6 c1 8b 8d ?? ?? ff ff 0f b6 84 05 ?? ?? ff ff 32 44 1a 08 88 04 11 42 81 fa}  //weight: 4, accuracy: Low
        $x_1_2 = {83 c4 0c 8d 44 24 30 50 8d 84 24 5c 01 00 00 50 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_YAV_2147911991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.YAV!MTB"
        threat_id = "2147911991"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 4c 24 58 8d 14 07 03 54 24 28 0f b6 0c 01 83 c0 01 30 0a 39 c6 75 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_AI_2147913707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AI!MTB"
        threat_id = "2147913707"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {f3 a5 66 a5 8b f4 6a 40 68 00 30 00 00 68 ?? ?? 00 00 6a 00 ff 15 ?? ?? ?? 00 3b f4 e8}  //weight: 2, accuracy: Low
        $x_2_2 = "Shellcode is written to allocated memory!" ascii //weight: 2
        $x_1_3 = "msfhe byhlcodhShel1" ascii //weight: 1
        $x_1_4 = "hll Ah32.dhuser0" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_ShellcodeRunner_HNC_2147922231_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.HNC!MTB"
        threat_id = "2147922231"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 c2 42 30 01 3b d6}  //weight: 2, accuracy: High
        $x_1_2 = {2a d0 80 c2 ?? 30 54 0d ?? 41 83 f9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_MEZ_2147935215_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.MEZ!MTB"
        threat_id = "2147935215"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 d7 8b 45 fc 33 d2 bb 10 00 00 00 f7 f3 0f b6 92 ?? ?? ?? ?? 23 fa 0b f7 0b ce 8b 45 f8 03 45 fc 88 08 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_CCIR_2147936514_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.CCIR!MTB"
        threat_id = "2147936514"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {c6 45 e8 3f c6 45 e9 6f c6 45 ea 2b c6 45 eb d3 c6 45 ec 20 c6 45 ed b2 c6 45 ee c1 c6 45 ef 77 c6 45 f0 42 c6 45 f1 4c c6 45 f2 63 c6 45 f3 6d c6 45 f4 09 c6 45 f5 8a c6 45 f6 ec c6 45 f7 ed c6 45 f8 a3 c6 45 f9 29 c6 45 fa 36}  //weight: 2, accuracy: High
        $x_1_2 = {51 50 53 57 53 ff 75 0c ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_DAA_2147936778_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.DAA!MTB"
        threat_id = "2147936778"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {55 8d ac 24 58 fd ff ff 81 ec 28 03 00 00 a1 ?? ?? ?? ?? 89 85 a4 02 00 00 a1 64 99 42 00 85 c0 74}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_DB_2147938206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.DB!MTB"
        threat_id = "2147938206"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {89 c1 8b 55 f0 8b 45 08 01 d0 31 cb 89 da 88 10 83 45 f0 01 83 55 f4 00 8b 45 f0 8b 55 f4 3b 45 e0 89 d0 1b 45 e4}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_BAA_2147940677_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.BAA!MTB"
        threat_id = "2147940677"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 45 10 0f b6 14 10 23 f2 f7 d6 23 ce 8b 85 ?? ?? ?? ?? 03 45 98 88 08 eb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_SCP_2147943379_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.SCP!MTB"
        threat_id = "2147943379"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {c1 e8 04 69 c0 ?? ?? ?? ?? 29 c1 89 c8 83 c0 64 89 04 24}  //weight: 3, accuracy: Low
        $x_2_2 = {89 d0 69 c0 ?? ?? ?? ?? 29 c1 89 c8 05 ?? ?? ?? ?? 89 04 24 e8}  //weight: 2, accuracy: Low
        $x_1_3 = "%s\\sys_check_%lu.tmp" ascii //weight: 1
        $x_1_4 = "resource_data.png" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_NIT_2147943747_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.NIT!MTB"
        threat_id = "2147943747"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {22 6c 69 62 2e 6d 69 6e 2e 6a 73 22 3b 0d 0a 20 20 20 20 20 20 20 20 75 73 69 6e 67 20 28 46 69 6c 65 53 74 72 65 61 6d 20 66 73 20 3d 20 6e 65 77 20 46 69 6c 65 53 74 72 65 61 6d 28 70 61 74 68 2c 20 46 69 6c 65 4d 6f 64 65 2e 4f 70 65 6e 2c 20 46 69 6c 65 41 63 63 65 73 73 2e 52 65 61 64 29 29}  //weight: 2, accuracy: High
        $x_2_2 = {6c 65 6e 20 3d 20 28 75 69 6e 74 29 66 73 2e 4c 65 6e 67 74 68 20 2f 20 34 20 2d 20 32 35 36 3b 0d 0a 0d 0a 20 20 20 20 20 20 20 20 20 20 20 20 49 6e 74 50 74 72 20 61 20 3d 20 42 6c 61 47 65 74 28 6c 65 6e 29 3b 0d 0a 0d 0a 20 20 20 20 20 20 20 20 20 20 20 20 66 6f 72 20 28 69 6e 74 20 69 20 3d 20 30 3b 20 69 20 3c 20 32 35 36 3b 20 69 2b 2b 29 20 7b 0d 0a 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 69 66 20 28 66 73 2e 52 65 61 64 28 62 75 66 66 65 72 2c 20 30 2c 20 34 29 20 21 3d 20 34 29}  //weight: 2, accuracy: High
        $x_1_3 = ".WriteByte(a, pos, (byte)((map[key] + 256 - (pos % 256)) % 256))" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_AGZ_2147944052_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AGZ!MTB"
        threat_id = "2147944052"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 e9 03 d1 c1 fa 05 8b c2 c1 e8 1f 03 c2 8a d0 c0 e2 03 2a d0 8a c1 c0 e2 03 2a c2 04 39 30 44 0d ?? 41 83 f9 1d 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_ISA_2147947863_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.ISA!MTB"
        threat_id = "2147947863"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {57 9c bf b9 b1 35 79 66 81 e7 b9 46 c1 e7 a7 66 f7 df 8b 7c 24 04 c7 44 24 04 06 c8 ef 7f ff 74 24 00 9d 8d 64 24 04}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_MMA_2147948386_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.MMA!MTB"
        threat_id = "2147948386"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 5b 0f b6 34 10 33 f1 8a 8e ?? ?? ?? ?? 30 4c 07 40 0f b6 4c 07 40 40 83 f8 10 7c}  //weight: 5, accuracy: Low
        $x_4_2 = {8b 55 14 8b c8 83 e1 ?? 8a 0c 11 30 0c 18 40 3b 45 1c 7c}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_NS_2147948818_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.NS!MTB"
        threat_id = "2147948818"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {33 d2 8a d4 89 15 40 ad 40 00 8b c8 81 e1 ff 00 00 00 89 0d 3c ad 40 00 c1 e1 08 03 ca 89 0d 38 ad 40 00 c1 e8 10 a3 34 ad 40 00 6a 01 e8 98 16 00 00 59 85 c0 75 08}  //weight: 3, accuracy: High
        $x_1_2 = {a3 18 ad 40 00 e8 d8 0e 00 00 e8 1a 0e 00 00 e8 25 0b 00 00 89 75 d0 8d 45 a4 50}  //weight: 1, accuracy: High
        $x_1_3 = "Videos\\login.bin" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_PAHP_2147951165_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.PAHP!MTB"
        threat_id = "2147951165"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {6a 18 59 33 ff 33 c0 ac 3c 61 7c 02 2c 20 c1 cf 0d 03 f8 e2 f0 81 ff 5b bc 4a 6a 8b 5a 10 8b 12 75}  //weight: 3, accuracy: High
        $x_2_2 = {8b 0a 69 c0 95 e9 d1 5b 69 c9 95 e9 d1 5b 8b d9 c1 eb 18 33 d9 69 db 95 e9 d1 5b 33 c3 83 ee 04 83 c2 04 4f 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_PAHQ_2147951166_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.PAHQ!MTB"
        threat_id = "2147951166"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {c6 04 0f 00 8a 19 2a d8 fe cb 40 88 1c 0a 41 3b 45 fc 76 ec}  //weight: 3, accuracy: High
        $x_2_2 = {8a 06 88 04 31 46 84 c0 75 f6}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_AE_2147951429_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AE!MTB"
        threat_id = "2147951429"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b c7 33 c9 c1 ef 10 25 ff 00 04 00 83 e7 07 a3 fc 85 40 00 81 cf 28 00 00 01 f7 d1 23 0d 94 80 40 00 f7 d7 23 3d ?? 80 40 00 89 3d ?? 80 40 00 89 0d 94 80 40 00 83 f8 01 76 0f 83 e7 bf}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_AHE_2147953341_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AHE!MTB"
        threat_id = "2147953341"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 45 e0 ff d0 89 45 d8 8d 85 c0 fe ff ff 89 04 24 8b 45 dc ff d0 83 ec ?? 85 c0 74}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 45 f4 8b 40 ?? 89 45 d4 8b 45 d4 83 c0 ?? 89 45 ec 8b 45 d4 83 c0 ?? 89 45 e8 83 7d f0}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_AD_2147954443_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AD!MTB"
        threat_id = "2147954443"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c7 45 f0 09 00 00 00 c7 45 c8 30 80 40 00 6a 00 68 80 00 00 00 6a 04 6a 00 6a 01 68 00 00 00 80 8b 45 c8 50 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_HP_2147955146_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.HP!MTB"
        threat_id = "2147955146"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f 05 48 8b 4d c4 48 8d 64 cc 28 5f 48 89 45 ?? e8 00 00 00 00}  //weight: 1, accuracy: Low
        $x_1_2 = {83 e8 08 33 c9 [0-48] ba 04 00 00 00 6b c2 00 8b 4c 05 c4 33 d2 89 4d}  //weight: 1, accuracy: Low
        $x_1_3 = {1c 33 c0 50 52 8d 4d e8 33 d2 52 51 8d 45 e0 33 c9 51 50 8b 45 0c 99 52 50 68 35 41 65 d2 8b 55}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_MK_2147955805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.MK!MTB"
        threat_id = "2147955805"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {f7 e1 c1 ea 03 8d 04 92 8b d1 03 c0 2b d0 89 95 ?? ?? ff ff 3b fe ?? ?? 89 17 83 c7 04 89 bd}  //weight: 15, accuracy: Low
        $x_10_2 = {ff ff 83 f9 64 7c a5 8b 8d ?? fd ff ff 8b c7 c6 85 ?? ?? ff ff 00 2b c1 ff b5 ?? ?? ff ff c1 f8 02 8b d7}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_LRK_2147956864_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.LRK!MTB"
        threat_id = "2147956864"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 19 88 18 8b 5d fc 88 11 0f b6 00 8b 4d 08 0f b6 d2 03 c2 25 ff 00 00 80 79 ?? 48 0d ?? ff ff ff 40 8a 84 05 ?? fe ff ff 30 04 19 43 89 5d fc 3b 5d 0c 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_GVE_2147957420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.GVE!MTB"
        threat_id = "2147957420"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "Start-Process notepad.exe" ascii //weight: 2
        $x_1_2 = "Stop-Process -Name calculator" ascii //weight: 1
        $x_1_3 = "New-Item -Path C:\\temp -ItemType Directory -Force" ascii //weight: 1
        $x_1_4 = "Remove-Item -Path C:\\temp\\*.tmp -Force" ascii //weight: 1
        $x_1_5 = "Copy-Item -Path C:\\file1.txt -Destination C:\\file2.txt" ascii //weight: 1
        $x_1_6 = {49 6e 76 6f 6b 65 2d 57 65 62 52 65 71 75 65 73 74 20 2d 55 72 69 [0-76] 2d 4f 75 74 46 69 6c 65 20 74 65 73 74 2e 68 74 6d 6c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_CG_2147957785_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.CG!MTB"
        threat_id = "2147957785"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {6a 00 6a 20 6a 03 6a 00 6a 03 68 00 00 00 c0 50 ff 15}  //weight: 5, accuracy: High
        $x_5_2 = {51 56 50 57 ff 15}  //weight: 5, accuracy: High
        $x_5_3 = {6a 04 68 00 10 00 00 56 6a 00 ff 15}  //weight: 5, accuracy: High
        $x_5_4 = {68 00 01 00 00 8d ?? 24 [0-4] 50 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_LMC_2147958066_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.LMC!MTB"
        threat_id = "2147958066"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 6c 24 18 0f be c0 03 e8 c1 cd 0d 46 8a 06 84 c0 75 f1 89 6c 24 18 8b 44 24 18 8b 6a 18 39 84 24 2c 01 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 0a 31 c8 b9 08 00 00 00 89 c6 83 e0 01 f7 d8 d1 ee 25 20 83 b8 ed 31 f0 49}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_TTP_2147958485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.TTP!MTB"
        threat_id = "2147958485"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 04 0f 8b 16 83 e8 15 88 04 0a 8b 06 31 d2 01 c8 89 45 ?? 89 c8 83 c1 01 f7 73 04 8b 03 0f b6 04 10 8b 55 e4 30 02 39 4d 10 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_XTP_2147958486_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.XTP!MTB"
        threat_id = "2147958486"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 d8 83 e8 ?? 88 02 8b 55 00 01 ca 0f be 02 89 c7 c1 e0 04 c1 ff 04 09 f8 88 02 89 c8 31 d2 f7 76 04 8b 7d 00 8b 06 01 cf 83 c1 01 0f b6 04 10 30 07 3b 4d 04 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_PBK_2147958771_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.PBK!MTB"
        threat_id = "2147958771"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {89 f8 31 c9 0f a2 31 c6 39 f0 75 03 8d 78 01 31 de 31 ce 31 d6 83 ef 01 75}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_ARR_2147959025_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.ARR!MTB"
        threat_id = "2147959025"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {41 0f b6 c2 41 32 c0 0f b6 c8 41 f6 c3 ?? 41 0f b6 c2 41 0f 44 c8 02 c0}  //weight: 8, accuracy: Low
        $x_12_2 = {48 ff c0 32 4a f0 88 0a 48 83 f8}  //weight: 12, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_ARR_2147959025_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.ARR!MTB"
        threat_id = "2147959025"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b 45 fc 8b 1c b0 03 df 8b fa 8a 0b 6b ff ?? 0f be c1 03 f8 43 84 c9}  //weight: 10, accuracy: Low
        $x_10_2 = {03 c7 8b 50 ?? 8b 48 ?? 03 d7 89 55 fc 03 cf 8b 50 ?? 03 d7 89 4d e4}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_ARR_2147959025_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.ARR!MTB"
        threat_id = "2147959025"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {29 c2 44 89 c0 89 d1 d3 e0 44 89 c9 09 c1 48 8b 55 f8}  //weight: 10, accuracy: High
        $x_8_2 = {0f b6 55 ca 8b 45 f4 48 98 48 63 d2 48 c1 e2}  //weight: 8, accuracy: High
        $x_2_3 = {48 01 d0 0f b6 00 0f b6 d0 0f b6 45 ?? 89 c1 d3 fa 89 d0 41 89 c1 48 8b 55 b8}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_ARR_2147959025_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.ARR!MTB"
        threat_id = "2147959025"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {46 0f b6 1c 01 45 30 cb 46 88 1c 02 46 0f b6 5c 01 ?? 45 30 cb 46 88 5c 02 ?? 46 0f b6 5c 01 ?? 45 30 cb 46 88 5c 02 02 46 0f b6 5c 01 03 45 30 cb 46 88 5c 02}  //weight: 11, accuracy: Low
        $x_9_2 = {46 0f b6 14 01 45 30 ca 46 88 14 02 49 ff c0 48 ff c8}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_LM_2147960484_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.LM!MTB"
        threat_id = "2147960484"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {83 e2 07 03 c2 c1 f8 03 89 45 d0 eb ?? 8b 55 d0 83 c2 09 89 55 d0 eb ?? 8b 45 d0 83 e8 08 89 45 d0}  //weight: 10, accuracy: Low
        $x_5_2 = {8b 95 24 ff ff ff 83 ea 04 89 95 24 ff ff ff e9 ?? ?? ?? ?? 6b 85 24 ff ff ff 05 89 85 24 ff ff ff e9 ?? ?? ?? ?? 8b 85 24 ff ff ff 99 b9 05 00 00 00 f7 f9 89 85 24 ff ff ff e9 ?? ?? ?? ?? 8b 95 24 ff ff ff 83 c2 06 89 95 24 ff ff ff}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_ARA_2147967000_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.ARA!MTB"
        threat_id = "2147967000"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b c1 33 d2 f7 f7 8a 82 e0 fe ?? ?? 32 81 f8 e7 ?? ?? 88 04 0e 41 81 f9 e5 16 00 00 72 e2}  //weight: 2, accuracy: Low
        $x_2_2 = {f7 f7 0f b6 82 ?? ?? ?? 10 32 81 ?? ?? 02 10 88 44 0e 03 83 c1 04 81 f9 ?? ?? ?? ?? 72 97}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_MKA_2147968145_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.MKA!MTB"
        threat_id = "2147968145"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {c7 45 fc 05 00 00 00 8d 55 e4 8b 45 e8 52 ff 36 8b 08 50 ff 51 1c 83 cf ff 89 45 d8 c7 45 fc ff ff ff ff 8b cf f0 0f c1 4e 08}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_MKA_2147968145_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.MKA!MTB"
        threat_id = "2147968145"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c6 44 24 68 bd 80 74 24 69 34 80 74 24 6a 35 80 74 24 6b 36 80 74 24 6c 37 80 74 24 6d 38 80 74 24 6e 39 80 74 24 6f 3a 80 74 24 70 3b 80 74 24 71 3c 34 3d}  //weight: 20, accuracy: High
        $x_15_2 = {40 0f b6 c7 2a c1 04 33 41 30 00 ff c7 4d 8d 40 01 83 ff 3a}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_KKB_2147968226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.KKB!MTB"
        threat_id = "2147968226"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8d 3c 80 bb 6e 5b cd 04 31 df 89 0c 24 8b 0d ?? ?? ?? ?? 8d 2c 40 31 dd 8b 4c 29 01 33 4c 3a 01 81 c1 e2 9c b5 dd 8b 15 ?? ?? ?? ?? 8b 92 73 5b cd 04 8b 3d ?? ?? ?? ?? c1 e0 02 35 6f 5b cd 04 8b 04 07 bf 6b 47 c0 39 31 f8 01 d0 40 51 56 ff d0 8b 4c 24 08 83 c4 08 b8 77 8b 62 3e}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_MKB_2147968297_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.MKB!MTB"
        threat_id = "2147968297"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {6b 4d fc 37 8b 45 f4 03 c1 89 45 f4 8b 45 fc 40 89 45 fc}  //weight: 20, accuracy: High
        $x_15_2 = {8b 4d fc 8b 45 f4 83 e1 01 03 c0 0b c1 89 45 f4 8b 45 fc 40 89 45 fc}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_LRC_2147968424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.LRC!MTB"
        threat_id = "2147968424"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 08 32 ca 02 ca 32 ca 88 08 40 4e}  //weight: 20, accuracy: High
        $x_1_2 = "AheadLib" ascii //weight: 1
        $x_2_3 = "MyUniqueAppMutexx" ascii //weight: 2
        $x_3_4 = "zlib1Org" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_SX_2147969024_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.SX!MTB"
        threat_id = "2147969024"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f b6 4c 15 ec 8b c1 83 e1 0f c1 e8 04 0f b6 80 ?? ?? ?? ?? 88 04 57 0f b6 81 ?? ?? ?? ?? 88 44 57 01 42 83 fa 10 72 d8}  //weight: 30, accuracy: Low
        $x_10_2 = {66 0f 64 c1 0f 55 c3 0f 55 d3 0f 54 d0 0f 28 c6 66 0f fc c1 0f 54 c2 0f 55 d1 0f 56 c2 0f 11 45 d8 68 04 01 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_SXA_2147969173_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.SXA!MTB"
        threat_id = "2147969173"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f b6 4c 15 ec 8b c1 83 e1 0f c1 e8 04 0f b6 ?? ?? ?? ?? ?? 88 04 57 0f b6 ?? ?? ?? ?? ?? 88 44 57 01 42 83 fa 10 72 d8}  //weight: 30, accuracy: Low
        $x_10_2 = {80 f9 05 0f b6 d8 0f b6 c2 8a d6 0f 47 d8 8a c6 2c 20 80 ea 61 0f b6 c8 80 fa 05 0f b6 c6 0f 47 c8 3a d9}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_SXB_2147969440_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.SXB!MTB"
        threat_id = "2147969440"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 d2 32 81 ?? ?? ?? ?? 88 44 0e ?? 8d 41 ?? f7 f7 0f b6 82 ?? ?? ?? ?? 33 d2 32 81 ?? ?? ?? ?? 88 44 0e ?? 8d 41 ?? f7 f7 0f b6 82 ?? ?? ?? ?? 33 d2 32 81 ?? ?? ?? ?? 88 44 0e ?? 8d 41 ?? f7 f7 0f b6 82 ?? ?? ?? ?? 32 81 ?? ?? ?? ?? 88 44 0e ?? 83 c1 ?? 81 f9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_SXC_2147970905_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.SXC!MTB"
        threat_id = "2147970905"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {c7 45 fc 07 00 00 00 8d 55 e0 8b 45 dc 52 ff 36 8b 08 50 ff 51 34 89 45 e8 c7 45 fc ff ff ff ff f0 0f c1 7e 08}  //weight: 30, accuracy: High
        $x_10_2 = "GameBox.exe" ascii //weight: 10
        $x_10_3 = "user.dat" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_DC_2147973515_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.DC!MTB"
        threat_id = "2147973515"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {69 59 b4 42 b3 90 68 bb 3f 6e d8 76 44 57 81 d5 f6 ce 93 fc 66 30 70 a4 e7 c4 7d 5e 78 cb 54 59 fc 4a 57 0f 1a a5 c7 81 e1 d4 fb 95 f0 bc b2 10 9a 1e 9c c5 35 b5 7c 81 60 9e 8a 43 5d 93 f7 96 db 35 d0 3e 39 8b 1c 7d a8 57 84 ec}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_SXD_2147976144_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.SXD!MTB"
        threat_id = "2147976144"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "] Patching ETW via VirtualProtect..." wide //weight: 5
        $x_10_2 = "] Retrieving shellcode into heap via WebClient..." wide //weight: 10
        $x_15_3 = "] Spawning hidden host process via CreateProcessW..." wide //weight: 15
        $x_20_4 = "] Writing payload to remote process..." wide //weight: 20
        $x_5_5 = "] Triggering execution via NtCreateThreadEx..." wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_YBJ_2147976436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.YBJ!MTB"
        threat_id = "2147976436"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8a 26 31 c9 41 39 3c 0e 74 13 50 32 24 0e 88 64 15 00 58 41 42 38 c1 76 ec 01 ce eb e3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_YBJ_2147976436_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.YBJ!MTB"
        threat_id = "2147976436"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {33 d0 65 4c 8b 02 4d 85 c0 0f 84 ?? ?? ?? ?? c7 44 24 18 ?? ?? ?? ?? c7 44 24 10 ?? ?? ?? ?? 8b 54 24 10 8b 44 24 18 48 33 c2 4a 8b 0c 00 48 85 c9}  //weight: 10, accuracy: Low
        $x_10_2 = {12 00 10 00 01 00 00 00 3a 00 10 00 00 00 00 00 06 70 10 00 00 00 00 00 8c 00 00 0b 22 00 10 00 01 00 00 00 01 40 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_YBJ_2147976436_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.YBJ!MTB"
        threat_id = "2147976436"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {eb 2f 8b 55 f4 8b 45 f0 8b 04 85 ?? ?? ?? ?? 89 54 24 04 89 04 24 a1}  //weight: 6, accuracy: Low
        $x_1_2 = "31c931db-ebff-5a33-04fe-89c604904fc1" ascii //weight: 1
        $x_1_3 = "fa3108ef-c801-c183-0140-29c839f975f4" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_A_2147978465_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.A!MTB"
        threat_id = "2147978465"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {31 f0 31 c2 89 d0 c1 e8 ?? 69 f0 ?? ?? 00 00 31 d6 81 f6 ?? ?? 00 00 69 d6 ?? ?? 00 00 81 f2 ?? ?? 00 00 0f b7 d2 31 d0 69 d0 ?? ?? 00 00 31 f2 81 f2 ?? ?? 00 00 0f b7 d2 69 f2 ?? ?? 00 00 31 c6}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_A_2147978465_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.A!MTB"
        threat_id = "2147978465"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {25 00 73 00 6a 00 50 c7 45 ?? 5c 00 25 00 c7 45 ?? 73 00 00 00}  //weight: 10, accuracy: Low
        $x_5_2 = "WMyUniqueAppMutexx" wide //weight: 5
        $x_1_3 = "cnima.xml" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*))) or
            ((1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_ShellcodeRunner_AR_2147983676_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AR!MTB"
        threat_id = "2147983676"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_12_1 = "shellcode_loader" ascii //weight: 12
        $x_5_2 = {50 8b c6 2b c7 50 8d 04 1f 50 eb}  //weight: 5, accuracy: High
        $x_3_3 = {c7 85 c4 fd ff ff 58 40 41 00 8d 85 b4 fd ff ff c7 85 d0 fd ff ff}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_AR_2147983676_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.AR!MTB"
        threat_id = "2147983676"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {ff d0 83 ec 08 89 45 c4 c7 85 ?? ?? ff ff 73 73 65 63 c7 85 ?? ?? ff ff 6f 72 50 74 c7 85 ?? ?? ff ff 6e 65 72 72 c7 85 ?? ?? ff ff 75 43 74 65 66 c7 85 ?? ?? ff ff 47 00 8d 85 ?? ?? ff ff 89 04 24}  //weight: 10, accuracy: Low
        $x_5_2 = {ff ff 6c 00 66 c7 85 ?? ff ff ff 6c 00 66 c7 85 ?? ff ff ff 64 00 66 c7 85 ?? ff ff ff 2e 00 66 c7 85 ?? ff ff ff 32 00 66 c7 85 ?? ff ff ff 33 00 66 c7 85 ?? ff ff ff 6c 00 66 c7 85 ?? ff ff ff 65 00 66 c7 85 ?? ff ff ff 6e 00 66 c7 85 ?? ff ff ff 72 00 66 c7 85 ?? ff ff ff 65 00 66 c7 85 ?? ff ff ff 4b 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ShellcodeRunner_FE_2147984990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ShellcodeRunner.FE!MTB"
        threat_id = "2147984990"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ShellcodeRunner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {8b 45 08 8b 80 ?? ?? ?? ?? 83 f8 3f 76 ?? 8b 45 08 89 04 24 e8 ?? ?? ?? ?? 8b 55 0c 8b 45 f8 01 d0 0f b6 18 8b 45 08 8b 80 ?? ?? ?? ?? 8d 48 01 8b 55 08 89 8a ?? ?? ?? ?? 8b 55 08 0f b6 4c 02 40 8b 55 10 8b 45 f8 01 d0 31 cb 89 da 88 10 83 45 f8 01 8b 45 f8 3b 45 14 72}  //weight: 4, accuracy: Low
        $x_1_2 = ".dat" ascii //weight: 1
        $x_1_3 = "VirtualProtect failed with code 0x%x" ascii //weight: 1
        $x_1_4 = "out of range, targeting %p" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

