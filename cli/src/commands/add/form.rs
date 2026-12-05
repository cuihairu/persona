use super::*;

pub(super) fn create_identity_interactive(args: &AddArgs, ui: &dyn PromptUi) -> Result<Identity> {
    // Get identity name
    let name = if let Some(name) = args.name.as_ref() {
        name.clone()
    } else {
        ui.input("Identity name", None, false)?
    };

    // Get identity type
    let identity_types = [
        ("personal", IdentityType::Personal),
        ("work", IdentityType::Work),
        ("social", IdentityType::Social),
        ("gaming", IdentityType::Gaming),
        ("financial", IdentityType::Financial),
        ("other", IdentityType::Custom("other".to_string())),
    ];

    let identity_type = if let Some(t) = args.identity_type.as_ref() {
        t.parse::<IdentityType>()
            .unwrap_or(IdentityType::Custom(t.clone()))
    } else {
        let type_names: Vec<&str> = identity_types.iter().map(|(name, _)| *name).collect();
        let selection = ui.select("Identity type", &type_names, Some(0))?;
        identity_types[selection].1.clone()
    };

    // Get description
    let description = if let Some(desc) = args.description.as_ref() {
        desc.clone()
    } else {
        ui.input("Description", None, true)?
    };

    // Get email
    let email = if let Some(email) = args.email.as_ref() {
        Some(email.clone())
    } else {
        let email_input = ui.input("Email (optional)", None, true)?;
        if email_input.is_empty() {
            None
        } else {
            Some(email_input)
        }
    };

    // Get phone
    let phone = if let Some(phone) = args.phone.as_ref() {
        Some(phone.clone())
    } else {
        let phone_input = ui.input("Phone (optional)", None, true)?;
        if phone_input.is_empty() {
            None
        } else {
            Some(phone_input)
        }
    };

    // Get additional attributes
    let attributes_map = collect_additional_attributes(ui)?;

    // Get tags
    let tags_vec = collect_tags(ui)?;

    // Create identity using persona-core constructor
    let mut identity = Identity::new(name, identity_type);

    // Set optional fields
    if !description.is_empty() {
        identity.description = Some(description);
    }
    identity.email = email;
    identity.phone = phone;
    // Apply collected tags/attributes
    if !tags_vec.is_empty() {
        identity.tags = tags_vec;
    }
    if !attributes_map.is_empty() {
        // Convert Value -> String for storage
        for (k, v) in attributes_map {
            let s = match v {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                other => other.to_string(),
            };
            identity.attributes.insert(k, s);
        }
    }

    Ok(identity)
}

pub(super) fn create_identity_non_interactive(args: &AddArgs) -> Result<Identity> {
    let name = args
        .name
        .as_ref()
        .cloned()
        .context("Identity name is required in non-interactive mode")?;

    let identity_type = args
        .identity_type
        .as_ref()
        .map(|t| {
            t.parse::<IdentityType>()
                .unwrap_or(IdentityType::Custom(t.clone()))
        })
        .unwrap_or(IdentityType::Personal);

    let mut identity = Identity::new(name, identity_type);

    // Set optional fields
    if let Some(desc) = args.description.as_ref() {
        if !desc.is_empty() {
            identity.description = Some(desc.clone());
        }
    }
    identity.email = args.email.clone();
    identity.phone = args.phone.clone();

    Ok(identity)
}

pub(super) fn collect_additional_attributes(ui: &dyn PromptUi) -> Result<HashMap<String, Value>> {
    let mut attributes = HashMap::new();

    if !ui.confirm("Add additional attributes?", false)? {
        return Ok(attributes);
    }

    println!(
        "{}",
        "Enter additional attributes (press Enter with empty key to finish):".dimmed()
    );

    loop {
        let key = ui.input("Attribute name", None, true)?;

        if key.is_empty() {
            break;
        }

        let value = ui.input(&format!("Value for '{}'", key), None, false)?;

        attributes.insert(key, Value::String(value));
    }

    Ok(attributes)
}

pub(super) fn collect_tags(ui: &dyn PromptUi) -> Result<Vec<String>> {
    if !ui.confirm("Add tags?", false)? {
        return Ok(Vec::new());
    }

    let tags_input = ui.input("Tags (comma-separated)", None, false)?;

    let tags = tags_input
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    Ok(tags)
}

pub(super) fn validate_identity(identity: &Identity) -> Result<()> {
    if identity.name.is_empty() {
        anyhow::bail!("Identity name cannot be empty");
    }

    if identity.name.len() > 50 {
        anyhow::bail!("Identity name cannot exceed 50 characters");
    }

    // Validate email format if provided
    if let Some(email) = &identity.email {
        if !email.contains('@') || !email.contains('.') {
            anyhow::bail!("Invalid email format");
        }
    }

    // Validate phone format if provided
    if let Some(phone) = &identity.phone {
        if phone.len() < 10 {
            anyhow::bail!("Phone number too short");
        }
    }

    Ok(())
}
