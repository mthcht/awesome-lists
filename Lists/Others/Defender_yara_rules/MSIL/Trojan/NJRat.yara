rule Trojan_MSIL_NJRat_SR_2147756887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.SR!MTB"
        threat_id = "2147756887"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Exceptiona firewall delete allowedprogram" ascii //weight: 1
        $x_1_2 = "/c ping 0 -n 2 & del" ascii //weight: 1
        $x_1_3 = "duckapp.duckdns.org" ascii //weight: 1
        $x_1_4 = "\\log.txt" ascii //weight: 1
        $x_1_5 = "HACKITUP" ascii //weight: 1
        $x_1_6 = "Co%nect" ascii //weight: 1
        $x_1_7 = "#ystem$rive" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (5 of ($x*))
}

rule Trojan_MSIL_NJRat_TW_2147762573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.TW!MTB"
        threat_id = "2147762573"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {64 6d 46 79 [0-21] 42 75 5a 58 63 67 51 57 4e 30 61 58 5a 6c 57 45 39 69 61 6d 56 6a 64 43 67 69 55 32 68 6c 62 47 77 75 51 58 42 77 62 47 6c 6a 59 58 52 70 62 32 34 69 4b 54 73 4e [0-21] 55 32 68 6c 62 47 78 46 65 47 56 6a 64 58 52 6c 4b 43 4a 36 65 69 49 73 49 43 49 69 4c 43 41 69 49 69 77 67 49 6b 39 77 5a 57 34 69 4c 43 41 69 4d 53 49 70 4f 77}  //weight: 1, accuracy: Low
        $x_1_2 = "HiddenSTUp" ascii //weight: 1
        $x_1_3 = "\\oi.com.js" ascii //weight: 1
        $x_1_4 = "\\oi.com.lnk" ascii //weight: 1
        $x_1_5 = "\\AVG\\Antivirus\\AVGUI.exe" ascii //weight: 1
        $x_1_6 = "\\AVAST Software\\Avast\\avastUI.exe" ascii //weight: 1
        $x_1_7 = "\\KasperSky Lab\\" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (6 of ($x*))
}

rule Trojan_MSIL_NJRat_RS_2147837788_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.RS!MTB"
        threat_id = "2147837788"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {7e 0a 00 00 04 07 09 16 6f 2c 00 00 0a 13 04 12 04 28 2d 00 00 0a 6f 2e 00 00 0a 00 09 17 d6 0d 09 08 31 dc}  //weight: 5, accuracy: High
        $x_5_2 = {7e 0a 00 00 04 6f 2f 00 00 0a 28 14 00 00 06 26 de 10}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_RS_2147837788_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.RS!MTB"
        threat_id = "2147837788"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {07 6f 44 00 00 0a 17 da 2b 2c 16 0d 2b 2b 7e 0d 00 00 04 07 09 16 6f 45 00 00 0a 13 04 12 04 28 46 00 00 0a 2b 03}  //weight: 2, accuracy: High
        $x_2_2 = {09 17 d6 0d 2b 03 0c 2b d1 09 08 31 02 2b 05 2b cd 0b 2b bc}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_RPZ_2147844311_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.RPZ!MTB"
        threat_id = "2147844311"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0c 00 06 1f 0c 58 06 1f 0c 58 4a 17 d6 54 06 1f 10 58 06 1f 0c 58 4a 11 04 8e 69 fe 04 52 06 1f 10 58 46 2d ad}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_RPZ_2147844311_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.RPZ!MTB"
        threat_id = "2147844311"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 05 11 0a 8f 0b 00 00 01 25 47 08 d2 61 d2 52 11 0a 20 ff 00 00 00 5f 2d 0b 08 08 5a 20 b7 5c 8a 00 6a 5e 0c 11 0a 17 58 13 0a 11 0a 11 05 8e 69 32 cd 11 06 2a}  //weight: 1, accuracy: High
        $x_1_2 = "(-_-)zzz" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_ARA_2147892012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.ARA!MTB"
        threat_id = "2147892012"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {00 02 09 11 04 9a 28 ?? ?? ?? 0a 28 ?? ?? ?? 06 13 05 06 09 11 04 17 58 9a 28 ?? ?? ?? 0a 11 05 28 ?? ?? ?? 0a 00 06 09 11 04 17 58 9a 28 ?? ?? ?? 0a 28 ?? ?? ?? 0a 26 00 11 04 18 58 13 04 11 04 09 28 ?? ?? ?? 2b 17 59 fe 04 13 07 11 07 2d af}  //weight: 2, accuracy: Low
        $x_2_2 = "\\obj\\Debug\\StubBinder.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_ARA_2147892012_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.ARA!MTB"
        threat_id = "2147892012"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "$07dcdb0c-ffd7-4bb2-ae1e-3760ce7cfca2" ascii //weight: 2
        $x_2_2 = "\\Binder By Ox muhammed\\stub\\obj\\x86\\Release\\stub.pdb" ascii //weight: 2
        $x_2_3 = "stub.exe" ascii //weight: 2
        $x_2_4 = "stub.Resources" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_CBK_2147958284_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.CBK!MTB"
        threat_id = "2147958284"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 11 04 18 6f ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 03 08 6f ?? 00 00 0a 28 ?? 00 00 0a 6a 61 b7 28 ?? 00 00 0a 28 ?? 00 00 0a 13 05 07 11 05 6f ?? 00 00 0a 26 08 03 6f ?? 00 00 0a 17 da fe 01 13 06 11 06 2c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_LVN_2147963827_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.LVN!MTB"
        threat_id = "2147963827"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {01 13 04 08 28 ?? 00 00 0a 03 6f ?? 00 00 0a 6f ?? 00 00 0a 13 05 11 05 16 11 04 16 1f 10 28 ?? 00 00 0a 00 11 05 16 11 04 1f 0f 1f 10 28 ?? 00 00 0a 00 07 11 04 6f ?? 00 00 0a 00 07 18 6f ?? 00 00 0a 00 07 6f ?? 00 00 0a 13 06 02 28 ?? 00 00 0a 13 07 28 ?? 00 00 0a 11 06 11 07 16 11 07 8e 69 6f ?? 00 00 0a 6f ?? 00 00 0a 0d 09 0a de}  //weight: 2, accuracy: Low
        $x_2_2 = {72 5a 9e 02 70 28 ?? 00 00 0a 72 6a 9e 02 70 28 ?? 00 00 0a 72 6e 9e 02 70 28 ?? 00 00 0a 28 ?? 00 00 0a 0c 08 2c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_CAT_2147971879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.CAT!MTB"
        threat_id = "2147971879"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 06 04 6f ?? 00 00 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 6f ?? 00 00 0a 0b 07 02 16 02 8e 69 6f ?? 00 00 0a 0c de 14 07 ?? 06 07 6f 2c 00 00 0a dc 06 2c 06 06 6f ?? 00 00 0a dc 08 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_GVN_2147974292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.GVN!MTB"
        threat_id = "2147974292"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "StartKeylogger" ascii //weight: 10
        $x_10_2 = "Njrat.Stub" ascii //weight: 10
        $x_10_3 = "CaptureScreen" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_IVN_2147976615_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.IVN!MTB"
        threat_id = "2147976615"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "explorer.RegisterScreen.resources" ascii //weight: 10
        $x_10_2 = "e53w34m968awCm9P85taUZe" ascii //weight: 10
        $x_10_3 = "Wow64GetThreadContextx" ascii //weight: 10
        $x_10_4 = "NtUnmapViewOfSection" ascii //weight: 10
        $x_10_5 = "WriteProcessMemory" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_BVN_2147978592_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.BVN!MTB"
        threat_id = "2147978592"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {7e 5b 00 00 04 11 04 6f ?? 00 00 0a 09 fe 01 13 05 11 05 2c 1f 00 06 7e 5a 00 00 04 11 04 6f ?? 00 00 0a 13 06 12 06 28 ?? 01 00 0a 28 ?? 00 00 0a 0a 2b 1b 00 11 04 17 58 13 04 11 04 7e 5b 00 00 04 6f ?? 00 00 0a fe 04 13 07 11 07 2d b0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_EVN_2147978593_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.EVN!MTB"
        threat_id = "2147978593"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "unD3ath" ascii //weight: 10
        $x_10_2 = "Decrypt" ascii //weight: 10
        $x_10_3 = "CreateStartupShortcut" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_FVN_2147978594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.FVN!MTB"
        threat_id = "2147978594"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {16 0a 2b 11 02 06 02 06 93 ?? ?? 00 00 00 61 d1 9d 06 17 58 0a 06 02 8e 69 32 e9 02}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_HVN_2147978595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.HVN!MTB"
        threat_id = "2147978595"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {31 02 09 28 ?? 00 00 0a 03 09 03 6f ?? 00 00 0a 5d 17 d6 28 ?? 00 00 0a da 13 04 07 11 04 28 ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 0b 09 17 d6 0d 09 08 31 cb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_JVN_2147978596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.JVN!MTB"
        threat_id = "2147978596"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0b 06 8e 69 8d 15 00 00 01 0c 16 0d 2b 15 00 08 09 06 09 91 07 09 07 8e 69 5d 91 61 d2 9c 00 09 17 58 0d 09 06 8e 69 fe 04 13 04 11 04 2d df}  //weight: 10, accuracy: High
        $x_10_2 = "FromBase64String" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_NJRat_VC_2147985757_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NJRat.VC!MTB"
        threat_id = "2147985757"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NJRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {20 01 14 00 00 8d ?? ?? ?? ?? 80 ?? ?? ?? ?? 20 02 00 00 00 7e ?? ?? ?? ?? 7b ?? ?? ?? ?? 3a ?? ?? ?? ?? 26 20 16 00 00 00 38}  //weight: 4, accuracy: Low
        $x_3_2 = "Plugin" ascii //weight: 3
        $x_3_3 = "Sendb" ascii //weight: 3
        $x_3_4 = "lastcap" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

