rule Trojan_MSIL_Yogi_A_2147978734_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Yogi.A!MTB"
        threat_id = "2147978734"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[stage] payload bytes:" wide //weight: 1
        $x_1_2 = "[stage] JNI_OnLoad export not found" wide //weight: 1
        $x_1_3 = "[stage] mapped base = 0x" wide //weight: 1
        $x_1_4 = "[mapper] GetProcAddress failed in" wide //weight: 1
        $x_1_5 = "[mapper] VirtualProtect failed on section" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Yogi_NM_2147983649_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Yogi.NM!MTB"
        threat_id = "2147983649"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Yogi"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {7a 00 06 17 58 0a 06 1b fe 04 0d 09}  //weight: 2, accuracy: High
        $x_2_2 = {00 04 1e 58 28 ?? 00 00 0a 06 1a 12}  //weight: 2, accuracy: Low
        $x_1_3 = "Alloc" ascii //weight: 1
        $x_1_4 = "Process" ascii //weight: 1
        $x_1_5 = "Resource" ascii //weight: 1
        $x_1_6 = "Write" ascii //weight: 1
        $x_1_7 = "Memory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 5 of ($x_1_*))) or
            ((2 of ($x_2_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

