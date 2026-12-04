rule Trojan_MSIL_Donut_NEAA_2147836651_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.NEAA!MTB"
        threat_id = "2147836651"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {08 03 2d 18 07 06 28 1d 00 00 0a 72 ?? 09 00 70 6f 1e 00 00 0a 6f 23 00 00 0a 2b 16 07 06 28 1d 00 00 0a 72 ?? 09 00 70 6f 1e 00 00 0a 6f 24 00 00 0a 17 73 25 00 00 0a 0d 09 02 16 02 8e 69}  //weight: 10, accuracy: Low
        $x_2_2 = "set_WindowStyle" ascii //weight: 2
        $x_2_3 = "Select CommandLine, ProcessID from Win32_Process" wide //weight: 2
        $x_2_4 = "ZWM2MzJmZDktMTY5NC00ZjRhLTliZmYtZjIwNjAwZTM3OTgx" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_GAU_2147848262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.GAU!MTB"
        threat_id = "2147848262"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0b 16 0c 2b 1d 00 06 07 08 16 6f ?? 00 00 0a 0d 12 03 28 ?? 00 00 0a 6f ?? 00 00 0a 00 00 08 17 58 0c 08 07 6f ?? 00 00 0a fe 04 13 04 11 04 2d d4}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_KA_2147849323_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.KA!MTB"
        threat_id = "2147849323"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {00 06 08 18 73 ?? 00 00 0a 0d 07 09 ?? ?? ?? ?? ?? 28 0a 00 00 0a 6f ?? 00 00 0a 00 00 08 18 58 0c 08 06 8e 69 fe 04 13 05 11 05 2d d3}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_AAEQ_2147850707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.AAEQ!MTB"
        threat_id = "2147850707"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {69 17 59 2b 3b 2b 2e 2b 3a 50 2b 3a 91 16 2c 39 26 2b 39 50 2b 39 2b 3a 50 07 91 9c 02 50 07 08 9c 06 16 2d d2 17 25 2c 0e 58 17 2c 02 0a 07 15 2c db 17 59 0b 06 07 32 ce 2a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_FNAA_2147903377_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.FNAA!MTB"
        threat_id = "2147903377"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {02 8e 69 8d 0f 00 00 01 0a 16 0b 2b 13 06 07 02 07 91 03 07 03 8e 69 5d 91 61 d2 9c 07 17 58 0b 07 02 8e 69 32 e7}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_KAB_2147910955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.KAB!MTB"
        threat_id = "2147910955"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {07 61 0b 07 20 ?? ?? ?? ?? 61 07 20 ?? ?? ?? ?? 62 0b 59 0a 07}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_KAC_2147913640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.KAC!MTB"
        threat_id = "2147913640"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {06 08 02 08 91 07 08 07 8e 69 5d 91 61 d2 9c 00 08 17 58 0c 08 02 8e 69 fe 04 13 04 11 04 2d df}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_UJAA_2147919390_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.UJAA!MTB"
        threat_id = "2147919390"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 0b 07 72 ?? 00 00 70 28 ?? 00 00 0a 72 ?? 00 00 70 28 ?? 00 00 0a 6f ?? 00 00 0a 0c 73 ?? 00 00 0a 0d 09 08 17 73 ?? 00 00 0a 13 04 11 04 06 16 06 8e 69 6f ?? 00 00 0a 09 6f ?? 00 00 0a 0a dd}  //weight: 4, accuracy: Low
        $x_1_2 = "ReadAsByteArrayAsync" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_MKV_2147941401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.MKV!MTB"
        threat_id = "2147941401"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {13 04 06 08 20 e8 03 00 00 73 3f 00 00 0a 13 05 00 11 05 1f 20 6f ?? 00 00 0a 13 06 73 41 00 00 0a 13 07 00 11 07 20 00 01 00 00 6f ?? 00 00 0a 00 11 07 17 6f ?? 00 00 0a 00 11 07 18 6f ?? 00 00 0a 00 11 07 11 06 09 6f ?? 00 00 0a 13 08 00 11 04 73 52 00 00 0a 13 09 00 11 09 11 08 16 73 47 00 00 0a 13 0a 11 0a 28 ?? 00 00 0a 73 53 00 00 0a 13 0b 00 11 0b 6f ?? 00 00 0a 13 0c de 4e}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_SLG_2147941585_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.SLG!MTB"
        threat_id = "2147941585"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {16 02 8e 69 7e 05 00 00 04 7e 08 00 00 04 6f ?? 00 00 06 13 0c 72 ?? 05 1a 70 13 04 00 11 04}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_ADN_2147952588_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.ADN!MTB"
        threat_id = "2147952588"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {16 0a 02 8e 16 fe 03 0d 09 2c 0d 00 02 16 9a 12 00 28 ?? 00 00 0a 26 00 06 19 fe 02 13 04 11 04 2c 11}  //weight: 5, accuracy: Low
        $x_3_2 = "heckerscool" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_TWK_2147953337_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.TWK!MTB"
        threat_id = "2147953337"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {7e 02 00 00 04 28 0b 00 00 0a 0b 28 0c 00 00 0a 07 6f 0d 00 00 0a 0c 11 05 28 0e 00 00 0a 7e 03 00 00 04 28 0f 00 00 0a 7d 04 00 00 04 11 05 7b 04 00 00 04 08 28 10 00 00 0a 28 11 00 00 0a 11 05 7b 04 00 00 04 28 12 00 00 0a de 03 26 de 00 28 03 00 00 06 26 de 03}  //weight: 2, accuracy: High
        $x_2_2 = {73 13 00 00 0a 0d 09 11 05 7b 04 00 00 04 6f 14 00 00 0a 09 17 6f 15 00 00 0a 09 17 6f 16 00 00 0a 09 17 6f 17 00 00 0a 09 28 18 00 00 0a 26 11 05 fe 06 09 00 00 06 73 19 00 00 0a 73 1a 00 00 0a 13 04 11 04 17 6f 1b 00 00 0a 11 04 6f 1c 00 00 0a 16 28 1d 00 00 0a de 09}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_TWX_2147954662_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.TWX!MTB"
        threat_id = "2147954662"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {28 75 00 00 06 73 44 00 00 0a 72 39 00 00 70 28 45 00 00 0a 28 04 00 00 06 72 ce 00 00 70 6f 08 00 00 2b 80 47 00 00 04 7e 47 00 00 04 6f 94 00 00 06 26 16 28 3e 00 00 0a 2a}  //weight: 2, accuracy: High
        $x_2_2 = {73 36 00 00 0a 25 28 37 00 00 0a 6f 38 00 00 0a 6f 39 00 00 0a 6f 3a 00 00 0a 25 17 6f 3b 00 00 0a 25 72 2d 00 00 70 6f 3c 00 00 0a 28 3d 00 00 0a 26 16 28 3e 00 00 0a de 0a 26 1f 0a 28 3f 00 00 0a de 00 28 76 00 00 06 2c b4}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_GPSF_2147963723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.GPSF!MTB"
        threat_id = "2147963723"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {44 6c 6c 49 6d 70 6f 72 74 41 74 74 72 69 62 75 74 65 00 6b 65 72 6e 65 6c 33 32 00 57 72 69 74 65 50 72 6f 63 65 73 73 4d 65 6d 6f 72 79 00 43 72 65 61 74 65 52 65 6d 6f 74 65 54 68 72 65 61 64 00 56 69 72 74 75 61 6c 50 72 6f 74 65 63 74 45 78 00 4f 70 65 6e 54 68 72 65 61 64 00 00}  //weight: 8, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_MK_2147964741_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut.MK!MTB"
        threat_id = "2147964741"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {11 00 70 7e 2e 00 00 04 28 25 00 00 0a 7e 34 00 00 04 7e 2e 00 00 04 28 25 00 00 0a 28 08 00 00 06 2c 09 02 17}  //weight: 20, accuracy: High
        $x_15_2 = {02 7b 35 00 00 04 72 ?? 12 00 70 28 25 00 00 0a 6f ca 00 00 0a 02 7b 38 00 00 04 6f c9 00 00 0a 02 7b 35 00 00 04 6f cb 00 00 0a}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Donut_AMTB_2147983422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Donut!AMTB"
        threat_id = "2147983422"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Donut"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "StealCreditCards" ascii //weight: 1
        $x_1_2 = "CreateVictimZip" ascii //weight: 1
        $x_1_3 = "StealSessionCookies" ascii //weight: 1
        $x_1_4 = "StealAllPasswords" ascii //weight: 1
        $x_1_5 = "StealerClient" ascii //weight: 1
        $x_1_6 = "StealDownloadsHistory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

