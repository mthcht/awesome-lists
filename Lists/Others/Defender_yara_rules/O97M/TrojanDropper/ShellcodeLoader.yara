rule TrojanDropper_O97M_ShellcodeLoader_GV_2147983351_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDropper:O97M/ShellcodeLoader.GV!MTB"
        threat_id = "2147983351"
        type = "TrojanDropper"
        platform = "O97M: Office 97, 2000, XP, 2003, 2007, and 2010 macros - those that affect Word, Excel, and PowerPoint"
        family = "ShellcodeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_MACROHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {2e 63 75 73 74 6f 6d 78 6d 6c 70 61 72 74 73 69 66 69 6e 73 74 72 28 70 61 72 74 2e 78 6d 6c 2c [0-32] 29}  //weight: 10, accuracy: Low
        $x_10_2 = "=objxml.createelement(\"b64\")" ascii //weight: 10
        $x_10_3 = ".datatype=\"bin.base64\"" ascii //weight: 10
        $x_10_4 = {3d 76 69 72 74 75 61 6c 61 6c 6c 6f 63 28 30 2c [0-20] 2c 6d 65 6d 5f 63 6f 6d 6d 69 74 6f 72 6d 65 6d 5f 72 65 73 65 72 76 65 2c 70 61 67 65 5f 72 65 61 64 77 72 69 74 65 29}  //weight: 10, accuracy: Low
        $x_10_5 = {76 69 72 74 75 61 6c 70 72 6f 74 65 63 74 [0-31] 2c 70 61 67 65 5f 65 78 65 63 75 74 65 5f 72 65 61 64 2c}  //weight: 10, accuracy: Low
        $x_10_6 = "=createthread(" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDropper_O97M_ShellcodeLoader_RHA_2147983803_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDropper:O97M/ShellcodeLoader.RHA!MTB"
        threat_id = "2147983803"
        type = "TrojanDropper"
        platform = "O97M: Office 97, 2000, XP, 2003, 2007, and 2010 macros - those that affect Word, Excel, and PowerPoint"
        family = "ShellcodeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_MACROHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "fuckindustry" ascii //weight: 20
        $x_10_2 = "virtualalloc" ascii //weight: 10
        $x_10_3 = "ecx (eax" ascii //weight: 10
        $x_10_4 = "kernel32" ascii //weight: 10
        $x_10_5 = "bin.base64" ascii //weight: 10
        $x_10_6 = "virtualprotect" ascii //weight: 10
        $x_10_7 = "createthread(0" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDropper_O97M_ShellcodeLoader_RHB_2147984470_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDropper:O97M/ShellcodeLoader.RHB!MTB"
        threat_id = "2147984470"
        type = "TrojanDropper"
        platform = "O97M: Office 97, 2000, XP, 2003, 2007, and 2010 macros - those that affect Word, Excel, and PowerPoint"
        family = "ShellcodeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_MACROHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "champFusion" ascii //weight: 20
        $x_10_2 = "CreateObject(" ascii //weight: 10
        $x_10_3 = "pvGetFil" ascii //weight: 10
        $x_10_4 = "adodb.stream" ascii //weight: 10
        $x_10_5 = "/easydore/document/champsFusion" ascii //weight: 10
        $x_10_6 = "ipadr" ascii //weight: 10
        $x_10_7 = "/easydore/document/fileupload" ascii //weight: 10
        $x_10_8 = "PostFile(" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

