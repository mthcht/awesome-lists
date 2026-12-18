rule Trojan_Win32_SitecoreSqlDump_BA_2147984659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SitecoreSqlDump.BA!MTB"
        threat_id = "2147984659"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SitecoreSqlDump"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "system.data.sqlclient.sqlconnection" wide //weight: 10
        $x_10_2 = "|out-file -filepath" wide //weight: 10
        $x_10_3 = "\\websites\\sitecore\\upload" wide //weight: 10
        $x_10_4 = "cmd.executereader(" wide //weight: 10
        $x_10_5 = "[convert]::frombase64string(" wide //weight: 10
        $x_10_6 = "trustservercertificate=true" wide //weight: 10
        $x_10_7 = "$s;$c.open()" wide //weight: 10
        $x_10_8 = "$irregular!" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

