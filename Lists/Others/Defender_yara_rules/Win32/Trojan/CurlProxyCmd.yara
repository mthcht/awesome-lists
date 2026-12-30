rule Trojan_Win32_CurlProxyCmd_PA_2147985665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CurlProxyCmd.PA!MTB"
        threat_id = "2147985665"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CurlProxyCmd"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "curl.exe" wide //weight: 5
        $x_1_2 = "--http1.1" wide //weight: 1
        $x_1_3 = "--proxy-anyauth" wide //weight: 1
        $x_1_4 = "--ssl-no-revoke" wide //weight: 1
        $x_1_5 = "cmd" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

