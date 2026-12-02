Usage of this library :

USAGE :

    match poly_verifier::verify_poly_serial("3k9Xm-P7vQw-2nRtL-8zHj", "MON_LOGICIEL_PRO", /*salt1*/ b"K9#mP2$vL8@qR5!xZ1", /*salt2*/ b"w7&N4*jT6^bY3%hG9")
    {
        Ok(days_left) => println!("License active ({} jours restants)", days_left),
        Err(err) => println!("Accès refusé : {:?}", err),
    }

