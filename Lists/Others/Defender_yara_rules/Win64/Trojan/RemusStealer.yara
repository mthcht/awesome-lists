rule Trojan_Win64_RemusStealer_ARM_2147969220_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.ARM!MTB"
        threat_id = "2147969220"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 89 04 24 48 89 4c 24 08 48 c7 44 24 10 00 00 00 00 48 c7 44 24 18 00 08 00 00 e8 ?? ?? ?? ?? 45 0f 57 ff 4c 8b 35 16 92 2e 00 65 4d 8b 36 4d 8b 36 48 8b 44 24 20 48 85 c0 0f 84 6e 01 00 00 48 89 44 24 28 48 8d 1d 10 25 14 00 b9 1d 00 00 00 48 89 cf e8}  //weight: 2, accuracy: Low
        $x_1_2 = {65 4d 8b 36 4d 8b 36 48 8b 44 24 20 0f 1f 40 00 48 85 c0 0f 84 05 02 00 00 48 8d 1d 4a ee 13 00 b9 0c 00 00 00 48 89 cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_ARR_2147969504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.ARR!MTB"
        threat_id = "2147969504"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c1 e2 08 0b d1 41 0f b6 4c 18 01 c1 e2 08 0b d1 41 0f b6 0c 18 c1 e2 08 0b d1 69 ca 89 35 14 7a 41 0f b6 54 18 07 c1 e2 08 2b f9 41 0f b6 4c 18 06 0b d1 c1 cf 13 41 0f b6 4c 18 05 c1 e2 08 0b d1 69 ff b1 79 37 9e 41 0f b6 4c 18 04 c1 e2 08 0b d1 69 ca 89 35 14 7a 41 0f b6 54 18 0b c1 e2 08 2b f1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_AMR_2147970378_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.AMR!MTB"
        threat_id = "2147970378"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 44 24 04 0f b6 c0 83 f0 13 88 44 24 04 0f b6 44 24 05 0f b6 c0 83 f0 13 88 44 24 05 0f b6 44 24 06 0f b6 c0 83 f0 13 88 44 24 06 0f b6 44 24 07 0f b6 c0 83 f0 13 88 44 24 07 b8 01 00 00 00 48 6b c0 00 48 8b 4c 24 18 0f b6 04 01 0f b6 4c 24 04 0f b6 c9 3b c1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_DGRS_2147972017_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.DGRS!MTB"
        threat_id = "2147972017"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 03 41 31 d0 41 31 d8 44 88 04 18 48 ff c3 48 39 d9 7e 07}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_PAA_2147972105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.PAA!MTB"
        threat_id = "2147972105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {44 0f b6 04 03 41 31 d0 41 31 d8 44 88 04 18 48 ff c3 48 39 d9}  //weight: 3, accuracy: High
        $x_2_2 = {44 0f b6 04 03 49 89 d1 49 c1 f9 08 45 29 c8 44 88 04 18 48 ff c3 48 39 d9}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_MJ_2147972205_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.MJ!MTB"
        threat_id = "2147972205"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8a 0c 30 80 f1 ?? 41 88 0c 00 41 ff c0 44 3b c7 72 ed}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_MK_2147973787_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.MK!MTB"
        threat_id = "2147973787"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 69 ?? ?? ?? ?? ?? 31 c2 8b 44 24 30}  //weight: 20, accuracy: Low
        $x_15_2 = {41 0f af c9 41 81 ?? ?? ?? ?? ?? 44 0f af ca 44 01 c9 41 31 c8 8b 4c 24 30 85 c9}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_SWD_2147974361_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.SWD!MTB"
        threat_id = "2147974361"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 48 8b 40 18 4c 8b 50 20 4c 8d 58 20 4d 39 d3 ?? ?? 0f 1f 40 00 49 8b 42 50 48 85 c0 74}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_NGT_2147974369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.NGT!MTB"
        threat_id = "2147974369"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 4c 8b 40 18 49 8b 50 10 49 83 c0 10 31 c0 4c 39 c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_ATSG_2147974735_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.ATSG!MTB"
        threat_id = "2147974735"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 83 ec 28 48 89 ce 48 8b 09 48 85 c9 74 22 66 66 66 66 66 66 2e 0f 1f 84 00 00 00 00 00 48 8b 39}  //weight: 5, accuracy: High
        $x_5_2 = {41 0f b6 46 01 49 ff c6 84 c0 74 14 0f b6 c0 8d 48 f7 83 f9 05 72 e9 83 f8 20 74 e4 0f 1f 40 00 4c 89 36 41 0f b6 16 b8 07 00 00 00 48 83 fa 7d 0f 87}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_SI_2147976372_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.SI!MTB"
        threat_id = "2147976372"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 d9 48 c1 f9 3f 48 29 ca 48 6b ca 1a 48 29 cb 48 8d 4b 1a 48 85 db 48 0f 4c d9 48 83 c3 41 48 8d 44 24 20 e8 50 c2 f7 ff e9 5c ff}  //weight: 1, accuracy: High
        $x_1_2 = "main.gwofotxtihapeqghlrlid" ascii //weight: 1
        $x_1_3 = "main.mibdqzjgkvwsaebatylen" ascii //weight: 1
        $x_1_4 = "main.pfdviozmtpnsvegtsw" ascii //weight: 1
        $x_1_5 = "main.ikvlhlnvv" ascii //weight: 1
        $x_1_6 = "main.rhkplytlabr" ascii //weight: 1
        $x_1_7 = "main.jfwchfx" ascii //weight: 1
        $x_1_8 = "main.qhzgyxo" ascii //weight: 1
        $x_1_9 = "main.Dzcl" ascii //weight: 1
        $x_1_10 = "main.Ncfsxqiifgcfbdy" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_Z_2147977287_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.Z!MTB"
        threat_id = "2147977287"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 31 c0 ff d0 48 83 c4 30 85 c0 0f 99 c0 66 8b 4d f8 66 83 e9 03 0f 94 c1 20 c8 0f b6 c0}  //weight: 1, accuracy: High
        $x_1_2 = {8b 44 24 54 48 98 ff 44 24 54 8b 4c 24 54 c0 e1 03 32 4c 04 58 88 4c 04 58 8b 44 24 54 83 f8 0d}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_RemusStealer_Z_2147977287_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.Z!MTB"
        threat_id = "2147977287"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "REMUS LOG" ascii //weight: 1
        $x_1_2 = "OpenClipboard" ascii //weight: 1
        $x_1_3 = "GetComputerNameA" ascii //weight: 1
        $x_1_4 = "BitBlt" ascii //weight: 1
        $x_1_5 = "GetUserNameA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_RF_2147978386_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.RF!MTB"
        threat_id = "2147978386"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 41 0c 8b 02 89 41 10 8b 42 04 89 41 14 8b 42 08 89 41 18 8b 42 0c 89 41 1c 8b 42 10 89 41 20 8b 42 14 89 41 24 8b 42 18 89 41 28 8b 42 1c 89 41 2c 44 89 49 30 49 c1 e9 20 44 89 49 34 41 8b 00 89 41 38 41 8b 40 04 89 41 3c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_PA_2147980201_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.PA!MTB"
        threat_id = "2147980201"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 4c 24 2c 48 63 c9 ff 44 24 2c 8b 54 24 2c 69 d2 b3 3b 00 00 66 33 54 4c 30 66 89 54 4c 30 8b 4c 24 2c 83 f9 [0-4] 72 [0-4] 48 8d 4c 24 30 31 d2 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_BM_2147981356_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.BM!MTB"
        threat_id = "2147981356"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 0f b6 04 02 44 88 04 06 48 ff c0 48 39 f8 7d 07 48 39 c8 7c ea 66 90 48 39 cf 7d 04}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_ARAZ_2147981504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.ARAZ!MTB"
        threat_id = "2147981504"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {89 ca 41 32 14 00 88 54 04 20 48 83 c0 01 49 39 c1 77 ed}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_NR_2147981791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.NR!MTB"
        threat_id = "2147981791"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {44 8d 48 d7 44 32 0c 11 46 88 0c 01 44 0f b6 4c 11 01 41 30 c1 46 88 4c 01 01 48 83 c1 02 04 52 48 83 f9 40 75 da}  //weight: 2, accuracy: High
        $x_2_2 = {44 8d 49 ae 44 32 4c 10 fe 46 88 4c 00 fe 44 8d 49 d7 44 32 4c 10 ff 46 88 4c 00 ff 44 0f b6 0c 10 41 30 c9 46 88 0c 00 48 83 c0 03 80 c1 7b 48 3d c2 00 00 00 75 c9}  //weight: 2, accuracy: High
        $x_1_3 = "cwrun_m" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_PR_2147981993_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.PR!MTB"
        threat_id = "2147981993"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 4c 24 2c ff 44 24 2c 48 63 c9 8b 54 24 2c 41 89 d0 41 81 e0 31 63 00 00 41 89 d1 81 ca 31 63 00 00 41 0f af d0 41 81 f0 31 63 00 00 41 81 e1 ce 9c 00 00 45 0f af c8 44 01 ca 66 31 54 4c 30 8b 4c 24 2c 83 f9 10 72}  //weight: 2, accuracy: High
        $x_3_2 = {06 c7 fc ff ad c5 fc ff 46 63 0b c6 fd 29 ac 8c 81 ef 52 53 27 b6 a6 19 dd 7c 86 df 77 43 4c a6 7d 09 ae 6c df cf 10 33 0e 0c 09 6a 9d d2 2d 62 b0 06 1c 62 43 59 36 28 36 17 43 3d ed fc ea ca}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_SV_2147982788_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.SV!MTB"
        threat_id = "2147982788"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {8b 45 fc c1 e0 05 33 45 f8 05 a6 f0 00 00 89 45 f8 8b 45 f0 05 34 07 00 00 33 45 fc 69 c0 b9 79 37 9e 89 45 fc 83 45 f4 01 83 7d f4 0f 7e d1 8b}  //weight: 8, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_ARAX_2147985296_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.ARAX!MTB"
        threat_id = "2147985296"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8b 3d fe 49 1c 00 31 c9 48 89 fa 41 b8 00 30 00 00 41 b9 40 00 00 00 ff d0}  //weight: 4, accuracy: High
        $x_4_2 = {8d 91 02 ff ff ff 0f b6 d2 0f b6 14 17 32 94 0f 01 ff ff ff 44 0f b6 c1 30 c2 42 32 14 07 88 94 0f 01 ff ff ff 04 d3 48 ff c1 48 81 f9 ff 01 00 00 75 cd}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_RemusStealer_CA_2147985438_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/RemusStealer.CA!MTB"
        threat_id = "2147985438"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "RemusStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {42 4d 53 52 01 00 00 00 00 00 00 00 00 00 00 00 84 1b 10 48 d3 fa f7 e2 c3 c8 3d a2 25 d6 13 74 d6 23 e3 19 69 0f 33 ea 7a 6b be 35 2b f2 ec f8 15 9d 47 3c 55 73 8e 22 e2 2f e7 77 36 75 77 4b 05 ca d6 43}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

