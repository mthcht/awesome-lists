rule TrojanDownloader_Win64_Malgent_NITB_2147941841_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Malgent.NITB!MTB"
        threat_id = "2147941841"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 83 ec 20 48 8d 6c 24 ?? 48 89 d6 48 89 cf 48 8d 0d ?? ?? ?? 00 ff 15 d1 5d 06 00 48 85 c0 74 20 48 8d 15 ?? ?? ?? 00 48 89 c1 ff 15 c4 5d 06 00 48 85 c0 4c 8d 05 ?? ?? ?? 00 4c 0f 45 c0 eb 07 4c 8d 05 ?? ?? ?? 00 4c 89 05 ?? ?? ?? ?? 48 89 f9 48 89 f2 48 83 c4 20}  //weight: 2, accuracy: Low
        $x_3_2 = "cm74336.tw1.ru/calc.execalc.exesrc" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Malgent_2147985317_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Malgent!atmn"
        threat_id = "2147985317"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "158.220.82.63:9000/photo.png" wide //weight: 3
        $x_3_2 = "FOLIAGE_SKIP" wide //weight: 3
        $x_1_3 = "VirtualProtect" wide //weight: 1
        $x_1_4 = "CreateThread" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule TrojanDownloader_Win64_Malgent_2147985317_1
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Malgent!atmn"
        threat_id = "2147985317"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "103.45.134.208:7878/aspnet_client/loot/acy.exe" ascii //weight: 3
        $x_3_2 = "\\_r.bat" ascii //weight: 3
        $x_1_3 = "cmd.exe /c \"\"" ascii //weight: 1
        $x_1_4 = "CreateProcessA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule TrojanDownloader_Win64_Malgent_2147985317_2
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Malgent!atmn"
        threat_id = "2147985317"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "cdn-a3f9c2.mimopack.net" ascii //weight: 3
        $x_3_2 = "SilvergateLabs.ServiceComponent" ascii //weight: 3
        $x_3_3 = "https://%s/dns-query?dns=%s" ascii //weight: 3
        $x_1_4 = "/fetch_archive/5a948c45cf8c3c8c8fdbfc58491ba7ee" ascii //weight: 1
        $x_1_5 = "ServiceComponent.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

