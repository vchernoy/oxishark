//! How captures are read, as the person who starts the server has chosen (`-d`, `-o`, `--compat` and
//! `--rules`). It is the same for every call, and no tool can change it.

use oxishark_core::capture::RecordInfo;
use oxishark_core::dissect::UdpPorts;
use oxishark_core::hierarchy::SsdpConversations;
use oxishark_core::options::Decoding;
use oxishark_core::{Compat, Fields, Flows, Frame, Limits, table};
use oxiwatch::rules::{self, Rules};
use std::path::PathBuf;

/// See the module. The default is what the server does without options.
#[derive(Debug, Clone)]
pub struct Settings {
    pub(crate) compat: Compat,
    pub(crate) decoding: Decoding,
    pub(crate) rules: Rules,
    /// The options that change how packets are decoded, as they were given.
    pub(crate) given: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            compat: Compat::default(),
            decoding: Decoding::default(),
            rules: Rules::builtin(),
            given: Vec::new(),
        }
    }
}

impl Settings {
    /// `-d <value>`, `-o <value>` or `--compat <value>`. A later value wins over an earlier one.
    ///
    /// # Errors
    /// With a message, when the value or the option is not known.
    pub fn set(&mut self, option: &str, value: &str) -> Result<(), String> {
        match option {
            "-d" => self.decoding.decode_as(value).map_err(|e| e.to_string())?,
            "-o" => self
                .decoding
                .set_preference(value)
                .map_err(|e| e.to_string())?,
            "--compat" => {
                self.compat = Compat::release(value).ok_or_else(|| {
                    format!(
                        "'{value}' is no release of tshark that --compat knows: 4.0, 4.2, 4.4 or \
                         4.6, also with a patch version, such as 4.6.4"
                    )
                })?;
            }
            _ => return Err(format!("unknown option '{option}'")),
        }
        self.given.push(format!("{option} {value}"));
        Ok(())
    }

    /// `--rules <file>`, all of them: they are added to the built-in rules.
    ///
    /// # Errors
    /// With the path and the line: a file that cannot be read, or a mistake in it.
    pub fn add_rules(&mut self, files: &[PathBuf]) -> Result<(), String> {
        self.rules = rules::load_with_builtin(files)?;
        Ok(())
    }

    /// What to tell the person about the rules.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        self.rules.notes()
    }

    /// What decides which rows there are, for a cursor: the question, and the options.
    pub(crate) fn asked<'a>(&'a self, question: &[&'a str]) -> Vec<&'a str> {
        let given = self.given.iter().map(String::as_str);
        question.iter().copied().chain(given).collect()
    }
}

/// Decodes the frames of one capture as the settings say, in file order.
pub(crate) struct Decoder {
    flows: Flows,
    compat: Compat,
    udp_ports: Option<UdpPorts>,
    ssdp: Option<SsdpConversations>,
    stats: bool,
}

impl Decoder {
    pub(crate) fn new(settings: &Settings) -> Self {
        let udp_ports = settings.decoding.udp_ports.clone();
        let ssdp = udp_ports.as_ref().is_some_and(UdpPorts::has_ssdp);
        Self {
            flows: settings.decoding.flows(Limits::default()),
            compat: settings.compat,
            udp_ports,
            ssdp: ssdp.then(SsdpConversations::default),
            stats: ssdp,
        }
    }

    /// For `summary`: collects the dissection facts that `Hierarchy::add_frame` (`-z io,phs`) uses,
    /// without turning on SSDP conversation tracking unless `-d <port>,ssdp` was given.
    pub(crate) fn for_summary(settings: &Settings) -> Self {
        let mut decoder = Self::new(settings);
        decoder.stats = true;
        decoder
    }

    /// The fields of the next frame.
    ///
    /// # Errors
    /// When `-d <port>,ssdp` has to remember too many conversations.
    pub(crate) fn frame(
        &mut self,
        frame: &Frame<'_>,
        info: &RecordInfo<'_>,
    ) -> Result<Fields, String> {
        let ports = self.udp_ports.clone();
        let (flows, stats) = (&mut self.flows, self.stats);
        let mut fields = table::record_fields_with(frame, info, flows, self.compat, ports, stats);
        if let Some(ssdp) = &mut self.ssdp {
            if !ssdp.observe(&mut fields, Limits::default().max_flows) {
                return Err("too many SSDP conversations".into());
            }
        }
        Ok(fields)
    }

    /// How many conversations were forgotten because there were too many.
    pub(crate) fn evicted(&self) -> u64 {
        self.flows.evicted()
    }
}
