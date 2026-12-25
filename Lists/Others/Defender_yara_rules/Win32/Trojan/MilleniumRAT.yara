rule Trojan_Win32_MilleniumRAT_2147985327_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/MilleniumRAT!atmn"
        threat_id = "2147985327"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "MilleniumRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "SELECT hostname, encryptedUsername, encryptedPassword, encType FROM moz_logins" ascii //weight: 2
        $x_2_2 = "SELECT guid, value_encrypted FROM local_stored_cvc" ascii //weight: 2
        $x_3_3 = "BrowserData/BrowserPasswords.txt" ascii //weight: 3
        $x_3_4 = "FILEMANAGER*ERROR:FILE_DOWNLOAD_FAILED" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

