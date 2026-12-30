rule TrojanDownloader_MSIL_ZComLoader_A_2147985542_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:MSIL/ZComLoader.A"
        threat_id = "2147985542"
        type = "TrojanDownloader"
        platform = "MSIL: .NET intermediate language scripts"
        family = "ZComLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {70 28 25 00 00 0a 73 26 00 00 0a 0b 07 72 97 00 00 70 6f 27 00 00 0a 74 09 00 00 1b 28 14 00 00 06 0a 06 28 28 00}  //weight: 15, accuracy: High
        $x_5_2 = "zCom.resources" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

