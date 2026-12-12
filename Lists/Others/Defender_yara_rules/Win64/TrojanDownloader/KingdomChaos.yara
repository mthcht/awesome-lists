rule TrojanDownloader_Win64_KingdomChaos_A_2147984061_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/KingdomChaos.A"
        threat_id = "2147984061"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "KingdomChaos"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "machinekey" wide //weight: 1
        $x_1_2 = "asp.net" wide //weight: 1
        $x_1_3 = "config" wide //weight: 1
        $x_1_4 = "autogenkeys" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

