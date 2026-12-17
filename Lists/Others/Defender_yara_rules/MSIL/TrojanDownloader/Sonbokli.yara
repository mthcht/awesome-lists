rule TrojanDownloader_MSIL_Sonbokli_NV_2147984497_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:MSIL/Sonbokli.NV!MTB"
        threat_id = "2147984497"
        type = "TrojanDownloader"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Sonbokli"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "%TEMP%\\stager.log" ascii //weight: 10
        $x_1_2 = {68 00 74 00 74 00 70 00 73 00 3a 00 2f 00 2f 00 [0-40] 2f 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 2e 00 62 00 69 00 6e 00}  //weight: 1, accuracy: Low
        $x_1_3 = {68 74 74 70 73 3a 2f 2f [0-40] 2f ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 2e 62 69 6e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

