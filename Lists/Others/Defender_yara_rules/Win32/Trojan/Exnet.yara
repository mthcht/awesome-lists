rule Trojan_Win32_Exnet_GVA_2147959030_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Exnet.GVA!MTB"
        threat_id = "2147959030"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b c8 83 c4 08 8d 71 01 8a 11 41 84 d2 75 f9 33 d2 2b ce 74 09 80 34 02 bb 42 3b d1 72 f7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Exnet_YBT_2147983872_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Exnet.YBT!MTB"
        threat_id = "2147983872"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8a 04 39 8d 52 01 30 42 ff 41 8b b5 44 ff ff ff 3b ce 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Exnet_YBS_2147985674_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Exnet.YBS!MTB"
        threat_id = "2147985674"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Exnet"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f5 e6 b2 58 ?? ?? ?? 03 b5 00 bd ?? ?? ?? 66 a2 0b 45 ?? ?? ?? 36 70 6e 1b ?? ?? ?? e6 e9 3f c8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

