rule Trojan_MSIL_Ky9Agent_AK_2147983162_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Ky9Agent.AK!MTB"
        threat_id = "2147983162"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Ky9Agent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0a 16 0b 2b 18 06 07 02 07 91 1f 5a 61 07 1d 5a 20 ff 00 00 00 5f 61 d2 9c 07 17 58 0b 07 02 8e 69}  //weight: 1, accuracy: High
        $x_1_2 = "KY9_STUB_DEBUG" ascii //weight: 1
        $x_1_3 = "KY9_WATCH" ascii //weight: 1
        $x_1_4 = "ky9_stage.log" ascii //weight: 1
        $x_1_5 = "KY9CFG" ascii //weight: 1
        $x_1_6 = "KY9DROP" ascii //weight: 1
        $x_1_7 = "handover: config at" ascii //weight: 1
        $x_1_8 = "handover: no config block" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

