rule HackTool_MSIL_ToolboxRelayUploader_MK_2147983658_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:MSIL/ToolboxRelayUploader.MK!MTB"
        threat_id = "2147983658"
        type = "HackTool"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ToolboxRelayUploader"
        severity = "High"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {2d 12 72 a9 02 00 70 28 04 00 00 06 1b 13 08 dd 17 02 00 00 72 e3 02 00 70 28 04 00 00 06 28 2e 00 00 0a 0a 02 28 38 00 00 0a 0b 7e 08 00 00 04 2d 11 14 fe 06 0a 00 00 06 73 39 00 00 0a 80 08 00 00 04 7e 08 00 00 04 7e 09 00 00 04 2d 11}  //weight: 5, accuracy: High
        $x_2_2 = "joined session as Host (delete)" ascii //weight: 2
        $x_2_3 = "RegisterVirtualFiles" ascii //weight: 2
        $x_2_4 = "AddToToolbox sent:" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

