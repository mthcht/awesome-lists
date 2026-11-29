rule Trojan_Win32_znyonm_2147983008_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/znyonm!atmn"
        threat_id = "2147983008"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "znyonm"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "wscript.exe" wide //weight: 10
        $x_10_2 = "\\AppData\\Local\\Temp\\\\CRK_UPDT_l3mccfm.vbs" wide //weight: 10
        $x_10_3 = "https://idm.0dy.ir/" wide //weight: 10
        $x_10_4 = "Version" wide //weight: 10
        $x_10_5 = "Download_URL" wide //weight: 10
        $x_10_6 = "20.7" wide //weight: 10
        $x_10_7 = "Crack" wide //weight: 10
        $x_10_8 = "\\AppData\\Local\\Google\\Chrome\\Application\\chrome.exe" wide //weight: 10
        $x_10_9 = "silent" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

