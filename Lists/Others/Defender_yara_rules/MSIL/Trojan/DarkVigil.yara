rule Trojan_MSIL_DarkVigil_AHB_2147972000_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/DarkVigil.AHB!MTB"
        threat_id = "2147972000"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "DarkVigil"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "KClient.DmtpFrame.Connection.FileTransferPlugin+<OnDmtpFileTransferring>d__" ascii //weight: 30
        $x_20_2 = "DClient.DmtpFrame.Helper.NoVpnHttpClientHelper+<LoopMessageAsync>d__" ascii //weight: 20
        $x_10_3 = "EClient.DmtpFrame.Connection.SystemEventsPlugin+<OnDmtpHandshaked>d__" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_DarkVigil_AZ_2147985265_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/DarkVigil.AZ!MTB"
        threat_id = "2147985265"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "DarkVigil"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {06 08 11 04 8f ?? 00 00 01 7e ?? 00 00 04 28 ?? 00 00 0a 6f ?? ?? ?? ?? 26 11 04 17 58 13 04 11 04 09 32 dc}  //weight: 8, accuracy: Low
        $x_5_2 = "<RunNewThreadMessageLoop>b__1_0" ascii //weight: 5
        $x_7_3 = "<ReportLogAsync>d__0" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

