rule Trojan_Win64_Btcon_2147985338_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Btcon!atmn"
        threat_id = "2147985338"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Btcon"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.collectTelegramSession" ascii //weight: 3
        $x_3_2 = "main.dumpYandexCreditCards" ascii //weight: 3
        $x_3_3 = "main.detectFirefoxWalletExtensions" ascii //weight: 3
        $x_3_4 = "main.scanForSecrets" ascii //weight: 3
        $x_2_5 = "main.markSelfForDeletion" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

