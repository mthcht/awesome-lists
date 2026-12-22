rule Trojan_Win64_IlxLoader_2147985004_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/IlxLoader!atmn"
        threat_id = "2147985004"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "IlxLoader"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "shell:write stage0 (GFM1 mask) + DeliveryCacheSync.Res-x64.dat" wide //weight: 4
        $x_3_2 = "shell:download done -> hand off to loader (-s 1 -n 1)" wide //weight: 3
        $x_3_3 = "DeliveryCacheSync.Uac-x64.dat" wide //weight: 3
        $x_2_4 = "GF_STAGE_INIT" wide //weight: 2
        $x_1_5 = "https://www.jkiuy.shop" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

