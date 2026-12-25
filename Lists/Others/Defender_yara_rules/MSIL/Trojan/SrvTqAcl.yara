rule Trojan_MSIL_SrvTqAcl_A_2147985281_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/SrvTqAcl.A"
        threat_id = "2147985281"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "SrvTqAcl"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {03 20 ff 01 1f 00 19 16 16 73 [0-10] 6f [0-8] 6f ?? ?? ?? ?? 16 2a}  //weight: 6, accuracy: Low
        $x_6_2 = {03 20 ff 01 1f 00 16 73 [0-10] 6f [0-8] 6f ?? ?? ?? ?? 16 2a}  //weight: 6, accuracy: Low
        $x_2_3 = "DirectoryAclGranter" ascii //weight: 2
        $x_4_4 = "SrvTqAcl.Client" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*))) or
            (all of ($x*))
        )
}

