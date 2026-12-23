rule Trojan_MSIL_IISNemesLoader_DB_2147984964_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/IISNemesLoader.DB!MTB"
        threat_id = "2147984964"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "IISNemesLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NEM_URL" ascii //weight: 1
        $x_1_2 = "INNER-ERR" ascii //weight: 1
        $x_1_3 = "nem.started" ascii //weight: 1
        $x_1_4 = "ALREADY-STARTED" ascii //weight: 1
        $x_1_5 = "DLERR" ascii //weight: 1
        $x_1_6 = "LOADERR" ascii //weight: 1
        $x_1_7 = "STARTED bytes=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_IISNemesLoader_DC_2147984965_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/IISNemesLoader.DC!MTB"
        threat_id = "2147984965"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "IISNemesLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NEMESIIS-CLR-OK" ascii //weight: 1
        $x_1_2 = "identity=ERR" ascii //weight: 1
        $x_1_3 = "machine=" ascii //weight: 1
        $x_1_4 = "get_MachineName" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

