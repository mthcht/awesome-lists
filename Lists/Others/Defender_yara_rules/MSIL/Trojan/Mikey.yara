rule Trojan_MSIL_Mikey_ND_2147916580_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.ND!MTB"
        threat_id = "2147916580"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 06 02 06 91 03 06 ?? ?? 00 00 0a 61 d2 9c 06 17 58 0a 06 02 8e 69}  //weight: 5, accuracy: Low
        $x_1_2 = "-- BUILD:" ascii //weight: 1
        $x_1_3 = "OpenProcess" ascii //weight: 1
        $x_1_4 = "VirtualAllocEx" ascii //weight: 1
        $x_1_5 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Mikey_MK_2147970054_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.MK!MTB"
        threat_id = "2147970054"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {72 31 00 00 70 28 01 00 00 06 72 3f 00 00 70 28 01 00 00 06 0a 28 02 00 00 06 06 28 03 00 00 06 25 17 1f 40 12 01 28 04 00 00 06 26 20 c3 00 00 00 28 14 00 00 0a}  //weight: 15, accuracy: High
        $x_10_2 = "BypassAMSI" ascii //weight: 10
        $x_5_3 = "BypassETW" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Mikey_SX_2147973766_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.SX!MTB"
        threat_id = "2147973766"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {28 57 00 00 0a 72 ?? ?? 00 70 28 36 00 00 0a 13 ?? 12 ?? fe 16 27 00 00 01 6f 37 00 00 0a 16 1e 6f 38 00 00 0a 72 ?? ?? 00 70 28 49 00 00 0a 28 40 00 00 0a 13 ?? 11 ?? 11 ?? 28 58 00 00 0a 00}  //weight: 30, accuracy: Low
        $x_10_2 = {28 53 00 00 0a 13 ?? 11 ?? 6f 54 00 00 0a 13 ?? 11 ?? 14 fe 03 13}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Mikey_SXA_2147974674_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.SXA!MTB"
        threat_id = "2147974674"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Initializing SocketIO client for http://" wide //weight: 10
        $x_10_2 = "SocketIO Connected! Registering agent..." wide //weight: 10
        $x_20_3 = "Command payload received from server." wide //weight: 20
        $x_5_4 = "webcam_list" wide //weight: 5
        $x_5_5 = "[Kill Error]:" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Mikey_A_2147981230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.A!MTB"
        threat_id = "2147981230"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {1f 0d 02 07 6f 28 00 00 0a 28 0e 00 00 06 16 28 0b 00 00 06 0c de 20}  //weight: 20, accuracy: High
        $x_10_2 = {28 13 00 00 0a 6f 14 00 00 0a 0b 28 15 00 00 0a 0c 72 03 00 00 70 0d 08 09 28 16 00 00 0a 0a 06 28 17 00 00 0a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Mikey_B_2147981285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.B!MTB"
        threat_id = "2147981285"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {72 4f a8 00 70 28 0a 00 00 0a 72 81 a8 00 70 28 0a 00 00 0a 72 db a8 00 70 28 0a 00 00 0a 28 01 00 00 06 fe 0e 00 00 28 0e 00 00 0a fe 0c 00 00 6f 0f 00 00 0a a2 6f 10 00 00 0a}  //weight: 10, accuracy: High
        $x_2_2 = "Hello.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Mikey_C_2147983842_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Mikey.C!MTB"
        threat_id = "2147983842"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {07 1f 20 6f 30 00 00 0a 06 28 31 00 00 0a 28 32 00 00 0a 13 04}  //weight: 20, accuracy: High
        $x_10_2 = {28 37 00 00 0a 08 17 6f 2d 00 00 0a 08 1b 20 ?? ?? ?? ?? 9c 07 08 8e 69 d3 1f 40 12 03 28}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

