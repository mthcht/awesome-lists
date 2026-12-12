rule Trojan_JS_Downloader_2147984073_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:JS/Downloader!atmn"
        threat_id = "2147984073"
        type = "Trojan"
        platform = "JS: JavaScript scripts"
        family = "Downloader"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "curl.exe" wide //weight: 10
        $x_10_2 = "\\AppData\\Local\\" wide //weight: 10
        $x_10_3 = "http://" wide //weight: 10
        $x_10_4 = "start" wide //weight: 10
        $x_10_5 = "-L -s" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_JS_Downloader_2147984073_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:JS/Downloader!atmn"
        threat_id = "2147984073"
        type = "Trojan"
        platform = "JS: JavaScript scripts"
        family = "Downloader"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "curl.exe" wide //weight: 10
        $x_10_2 = "\\AppData\\Local\\" wide //weight: 10
        $x_10_3 = "://factura-mbf.mrbasic.com/" wide //weight: 10
        $x_10_4 = "start" wide //weight: 10
        $x_10_5 = "-L -s" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

