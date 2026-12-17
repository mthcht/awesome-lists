rule Trojan_Linux_DirtyWrap_DA_2147984593_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/DirtyWrap.DA!MTB"
        threat_id = "2147984593"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "DirtyWrap"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {31 ff 6a 69 58 0f 05 31 d2 52 48 b8 2f 62 69 6e 2f 73 68 00 50 48 89 e7 52 57 48 89 e6 6a 3b 58 0f 05}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

