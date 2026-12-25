rule Trojan_Win32_PhemedroneStealer_2147985314_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/PhemedroneStealer!atmn"
        threat_id = "2147985314"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "PhemedroneStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "lynzastealer" wide //weight: 3
        $x_3_2 = "ParseDiscordTokens" ascii //weight: 3
        $x_3_3 = "GetTelegramDirectoryFromRegistry" ascii //weight: 3
        $x_3_4 = "{\"id\":1,\"method\":\"Network.getAllCookies\",\"params\":{}}" wide //weight: 3
        $x_1_5 = "BrowserVersion.txt" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

