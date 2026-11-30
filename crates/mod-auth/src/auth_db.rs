//! `auth_db`: credentials looked up in a database table.

use super::*;

impl Default for AuthDb {
    fn default() -> Self {
        Self {
            cfg: Mutex::new(DbCreds {
                url: String::new(),
                user_col: "username".into(),
                domain_col: "domain".into(),
                password_col: "password".into(),
                ha1_col: "ha1".into(),
                calculate_ha1: false,
                use_domain: false,
                load: vec![],
            }),
        }
    }
}

impl Module for AuthDb {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("db_url", Ty::Str, "", "Credentials database"),
            p("user_column", Ty::Str, "username", "Column with the user name"),
            p("domain_column", Ty::Str, "domain", "Column with the domain"),
            p("password_column", Ty::Str, "password", "Column with the plain password (read with calculate_ha1)"),
            p("password_column_2", Ty::Str, "ha1", "Column with the HA1 (read without calculate_ha1): MD5, or SHA-256 when 64 hex digits"),
            p("calculate_ha1", Ty::Bool, "false", "The column holds plain passwords"),
            p("use_domain", Ty::Bool, "false", "Match the domain too"),
            p("load_credentials", Ty::Str, "", "Extra columns to load into AVPs, ';'-separated"),
        ])
    }

    fn name(&self) -> &'static str {
        "auth_db"
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        let mut c = lock(&self.cfg);
        match name {
            "db_url" => c.url = v.str()?.into(),
            "user_column" => c.user_col = v.str()?.into(),
            "domain_column" => c.domain_col = v.str()?.into(),
            "password_column" => c.password_col = v.str()?.into(),
            "password_column_2" => c.ha1_col = v.str()?.into(),
            "calculate_ha1" => c.calculate_ha1 = v.int()? != 0,
            "use_domain" => c.use_domain = v.int()? != 0,
            "load_credentials" => c.load = v.str()?.split(';').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect(),
            "version_table" | "force_default_realm" => {}
            _ => return Err(format!("auth_db: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let auth = reg.api::<Auth>().ok_or("auth_db needs auth: put loadmodule \"auth\" before \"auth_db\"")?;
        let c = lock(&self.cfg).clone();
        if c.url.is_empty() {
            return Err("auth_db: modparam(\"auth_db\", \"db_url\", …) is required".into());
        }
        sip_db::connect(&c.url)?;
        auth.db.set(c).map_err(|_| "auth_db loaded twice".to_string())
    }
}
