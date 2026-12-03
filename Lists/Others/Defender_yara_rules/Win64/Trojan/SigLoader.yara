rule Trojan_Win64_SigLoader_MDB_2147983352_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SigLoader.MDB!MTB"
        threat_id = "2147983352"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SigLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = ": \"HRW0sJ9VH0Ls8Bbow4jW/TLvWWwMGl" ascii //weight: 2
        $x_1_2 = "JWFXmiWwOHYJ7" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

