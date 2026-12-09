rule Trojan_Win32_RaptorStealer_2147983766_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/RaptorStealer!atmn"
        threat_id = "2147983766"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "RaptorStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "grabbed_accounts" ascii //weight: 2
        $x_3_2 = "no ssfn/sentry data to bypass guard" ascii //weight: 3
        $x_2_3 = "/account/ajaxchangepassword" wide //weight: 2
        $x_3_4 = "google swap blocked by security check" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

