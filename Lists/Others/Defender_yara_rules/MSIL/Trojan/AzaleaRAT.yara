rule Trojan_MSIL_AzaleaRAT_PB_2147983157_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/AzaleaRAT.PB!MTB"
        threat_id = "2147983157"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "AzaleaRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "AZALEA_PLUGIN_CONFIG:" wide //weight: 7
        $x_1_2 = "get_Payload" ascii //weight: 1
        $x_1_3 = "Azalea.Agent" wide //weight: 1
        $x_1_4 = "get_ShellcodeData" ascii //weight: 1
        $x_1_5 = "WriteProcessMemory" ascii //weight: 1
        $x_1_6 = "get_InjectionMethod" ascii //weight: 1
        $x_1_7 = "get_BackdoorPassword" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

