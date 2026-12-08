rule Backdoor_Linux_VShell_KK_2147983574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Linux/VShell.KK!MTB"
        threat_id = "2147983574"
        type = "Backdoor"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 8c 24 38 01 00 00 48 8b 49 18 48 8b 84 24 48 03 00 00 ff d1 48 8b 8c 24 20 01 00 00 48 8b 49 18 48 8b 84 24 f8 00 00 00 ff d1}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Backdoor_Linux_VShell_KK_2147983574_1
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Linux/VShell.KK!MTB"
        threat_id = "2147983574"
        type = "Backdoor"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 8c 24 38 01 00 00 48 8b 49 18 48 8b 84 24 48 03 00 00 ff d1 48 8b 8c 24 20 01 00 00 48 8b 49 18 48 8b 84 24 f8 00 00 00 ff d1}  //weight: 20, accuracy: High
        $x_10_2 = "/home/vbccsb" ascii //weight: 10
        $x_5_3 = "log_de.log" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

