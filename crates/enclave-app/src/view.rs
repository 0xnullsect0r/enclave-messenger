//! Turns display data from the vault ([`enclave_ipc`]) into Slint models on
//! the UI thread.

use crate::{AppWindow, ContactRow, DeviceRow, FolderRow, MessageRow, PickRow, Screen, Sheet};
pub use enclave_ipc::{ClipFrames, Device, Effect, Msg, Pick, Preview, Row, Snapshot};
use slint::{
    Color, ComponentHandle, Image, Model, ModelRc, Rgb8Pixel, Rgba8Pixel, SharedPixelBuffer,
    SharedString, VecModel,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

thread_local! {
    /// Picture previews by (conversation, message position), for this run
    /// of the UI. Pixels only: mediad already decoded them.
    static PREVIEWS: RefCell<HashMap<(String, u64), Image>> = RefCell::new(HashMap::new());
    /// Profile photos by contact id ("me" for ours): the latest one.
    static AVATARS: RefCell<HashMap<String, Image>> = RefCell::new(HashMap::new());
    /// The stories of the last snapshot, for the viewer.
    static STORIES: RefCell<Vec<enclave_ipc::StoryRow>> = const { RefCell::new(Vec::new()) };
}

/// The stories of `who` (a contact's id; empty for ours) into the viewer,
/// with the pictures already decoded. Returns their keys, to open.
pub fn show_stories(ui: &AppWindow, who: &str) -> Vec<String> {
    let rows: Vec<enclave_ipc::StoryRow> = STORIES.with(|s| {
        s.borrow()
            .iter()
            .filter(|r| r.who == who)
            .cloned()
            .collect()
    });
    let cards: Vec<crate::StoryCard> = rows
        .iter()
        .map(|r| {
            let image = preview(&format!("story/{}", r.key), 0);
            crate::StoryCard {
                key: r.key.as_str().into(),
                text: r.text.as_str().into(),
                ago: r.ago.as_str().into(),
                picture: r.picture,
                has_image: image.is_some(),
                image: image.unwrap_or_default(),
                reached: r.reached as i32,
                waiting: r.waiting as i32,
            }
        })
        .collect();
    ui.set_story_view(ModelRc::from(Rc::new(VecModel::from(cards))));
    rows.into_iter().map(|r| r.key).collect()
}

/// The strip of people with stories, from a snapshot.
fn apply_stories(ui: &AppWindow, s: &Snapshot) {
    let mut people: Vec<crate::StoryPerson> = Vec::new();
    for r in s.stories.iter().filter(|r| !r.who.is_empty()) {
        if let Some(p) = people.iter_mut().find(|p| p.who.as_str() == r.who) {
            p.unviewed |= !r.viewed;
            continue;
        }
        let contact = s.contacts.iter().find(|c| c.id == r.who);
        let photo = contact.filter(|c| c.has_photo).and_then(|c| avatar(&c.id));
        people.push(crate::StoryPerson {
            who: r.who.as_str().into(),
            name: r.name.as_str().into(),
            initials: initials(&r.name).into(),
            tint: tint(contact.map_or(0, |c| c.tint)),
            has_photo: photo.is_some(),
            photo: photo.unwrap_or_default(),
            unviewed: !r.viewed,
        });
    }
    ui.set_story_people(ModelRc::from(Rc::new(VecModel::from(people))));
    ui.set_my_stories(s.stories.iter().filter(|r| r.who.is_empty()).count() as i32);
    ui.set_story_audience(ModelRc::from(Rc::new(VecModel::from(
        s.story_audience.iter().map(pick_row).collect::<Vec<_>>(),
    ))));
    ui.set_story_audience_count(s.story_audience.iter().filter(|p| p.selected).count() as i32);
    STORIES.with(|st| *st.borrow_mut() = s.stories.clone());
    if matches!(ui.get_sheet(), Sheet::Story | Sheet::MyStory) {
        show_stories(ui, ui.get_story_who().as_str());
    }
}

fn avatar(id: &str) -> Option<Image> {
    AVATARS.with(|a| a.borrow().get(id).cloned())
}

/// A profile photo came: into every list that shows that contact.
fn apply_avatar(ui: &AppWindow, who: &str, img: Image) {
    AVATARS.with(|a| a.borrow_mut().insert(who.to_string(), img.clone()));
    if who == "me" {
        ui.set_my_photo(img);
        ui.set_my_has_photo(true);
        return;
    }
    let update = |model: ModelRc<ContactRow>| {
        for i in 0..model.row_count() {
            if let Some(mut r) = model.row_data(i)
                && r.id.as_str() == who
            {
                r.photo = img.clone();
                r.has_photo = true;
                model.set_row_data(i, r);
            }
        }
    };
    update(ui.get_contacts());
    update(ui.get_requests());
    update(ui.get_archived());
    update(ui.get_members());
    update(ui.get_search_results());
    let mut c = ui.get_current();
    if c.id.as_str() == who {
        c.photo = img;
        c.has_photo = true;
        ui.set_current(c);
    }
}

fn preview(conversation: &str, seq: u64) -> Option<Image> {
    PREVIEWS.with(|p| p.borrow().get(&(conversation.to_string(), seq)).cloned())
}

/// Keep a preview and show it if its conversation is open.
/// A clip's frames: into the player, from the first frame.
pub fn apply_clip(ui: &AppWindow, c: ClipFrames) {
    let frames: Vec<Image> = c
        .frames
        .iter()
        .map(|f| {
            Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                f, c.width, c.height,
            ))
        })
        .collect();
    ui.set_player_index(0);
    ui.set_player_interval(i64::from(c.interval_ms.clamp(20, 2000)));
    ui.set_player_frames(ModelRc::from(Rc::new(VecModel::from(frames))));
}

/// A GIF search's results: a cell per GIF, for the pictures that follow.
pub fn apply_gifs(ui: &AppWindow, names: &[String]) {
    let cells: Vec<crate::GifCell> = names
        .iter()
        .map(|n| crate::GifCell {
            name: n.as_str().into(),
            has_image: false,
            image: Image::default(),
        })
        .collect();
    ui.set_gif_cells(ModelRc::from(Rc::new(VecModel::from(cells))));
    ui.set_gif_searched(true);
}

/// A sticker pack before adding it: its title, and a cell per sticker
/// for the pictures that follow.
pub fn apply_pack_preview(ui: &AppWindow, title: &str, n: u32) {
    ui.set_pack_preview_title(title.into());
    let cells: Vec<crate::StickerCell> = (0..n.min(64))
        .map(|i| crate::StickerCell {
            pack: enclave_ipc::PACK_PREVIEW.into(),
            index: i as i32,
            has_image: false,
            image: Image::default(),
        })
        .collect();
    ui.set_pack_preview_cells(ModelRc::from(Rc::new(VecModel::from(cells))));
}

pub fn apply_preview(ui: &AppWindow, p: Preview) {
    let img = Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        &p.pixels, p.width, p.height,
    ));
    if let Some(who) = p.conversation.strip_prefix("avatar/") {
        return apply_avatar(ui, who, img);
    }
    if let Some(key) = p.conversation.strip_prefix("story/") {
        let model = ui.get_story_view();
        for i in 0..model.row_count() {
            if let Some(mut c) = model.row_data(i)
                && c.key.as_str() == key
            {
                c.image = img.clone();
                c.has_image = true;
                model.set_row_data(i, c);
            }
        }
        return;
    }
    if p.conversation == enclave_ipc::GIF_RESULTS {
        let model = ui.get_gif_cells();
        if let Some(mut c) = usize::try_from(p.seq).ok().and_then(|i| model.row_data(i)) {
            c.image = img;
            c.has_image = true;
            model.set_row_data(p.seq as usize, c);
        }
        return;
    }
    PREVIEWS.with(|c| {
        c.borrow_mut()
            .insert((p.conversation.clone(), p.seq), img.clone())
    });
    if p.conversation == enclave_ipc::PACK_PREVIEW {
        let model = ui.get_pack_preview_cells();
        if let Some(mut c) = usize::try_from(p.seq).ok().and_then(|i| model.row_data(i)) {
            c.image = img;
            c.has_image = true;
            model.set_row_data(p.seq as usize, c);
        }
        return;
    }
    if p.conversation.starts_with("stickers/") {
        let model = ui.get_sticker_cells();
        for i in 0..model.row_count() {
            if let Some(mut c) = model.row_data(i)
                && format!("stickers/{}", c.pack) == p.conversation
                && c.index as u64 == p.seq
            {
                c.image = img.clone();
                c.has_image = true;
                model.set_row_data(i, c);
            }
        }
        return;
    }
    if ui.get_current_id().as_str() != p.conversation {
        return;
    }
    let model = ui.get_messages();
    let seq = p.seq.to_string();
    for i in 0..model.row_count() {
        if let Some(mut r) = model.row_data(i)
            && r.seq == seq
        {
            r.image = img.clone();
            r.has_image = true;
            model.set_row_data(i, r);
        }
    }
}

/// Contact art tints: muted, each at least 7:1 against the Paper initials.
const TINTS: [(u8, u8, u8); enclave_ipc::TINT_COUNT] = [
    (0x3F, 0x5A, 0x7A),
    (0x6B, 0x4E, 0x2E),
    (0x7A, 0x3F, 0x5A),
    (0x4E, 0x5F, 0x2E),
    (0x2E, 0x5F, 0x6B),
    (0x6B, 0x2E, 0x2E),
];

/// Initials for contact art: first letters of up to two words.
pub fn initials(name: &str) -> String {
    let s: String = name
        .split_whitespace()
        .filter_map(|w| w.chars().next())
        .take(2)
        .collect();
    if s.is_empty() {
        "?".into()
    } else {
        s.to_uppercase()
    }
}

fn tint(i: usize) -> Color {
    let (r, g, b) = TINTS[i % TINTS.len()];
    Color::from_rgb_u8(r, g, b)
}

fn row(r: &Row) -> ContactRow {
    let photo = r.has_photo.then(|| avatar(&r.id)).flatten();
    ContactRow {
        id: r.id.clone().into(),
        name: r.name.clone().into(),
        // Note to self is "Me".
        initials: if r.kind == 2 {
            "Me".into()
        } else {
            initials(&r.name).into()
        },
        tint: tint(r.tint),
        preview: crate::format::preview(&r.preview).into(),
        time: r.time.clone().into(),
        unread: r.unread,
        state: r.state,
        verified: r.verified,
        met: r.met,
        kind: r.kind,
        members: r.members,
        pinned: r.pinned,
        muted: r.muted,
        archived: r.archived,
        blocked: r.blocked,
        admin: r.admin,
        art: (r.art & 0x01ff_ffff) as i32,
        art_tint: art_tint((r.art >> 25) as usize),
        about: r.about.clone().into(),
        // Shown once the picture itself has come.
        has_photo: r.has_photo && photo.is_some(),
        photo: photo.unwrap_or_default(),
    }
}

/// Contact-art tints (`docs/17-design.md` §6.7): Pine and neutrals, never
/// Saffron.
const ART_TINTS: [(u8, u8, u8); 8] = [
    (0x1F, 0x5C, 0x4A),
    (0x2F, 0x7A, 0x63),
    (0x3E, 0x8F, 0x76),
    (0x4E, 0x6B, 0x5E),
    (0x5B, 0x5F, 0x57),
    (0x6F, 0x6A, 0x5E),
    (0x3D, 0x4A, 0x45),
    (0x7C, 0x8C, 0x83),
];

fn art_tint(i: usize) -> Color {
    let (r, g, b) = ART_TINTS[i % ART_TINTS.len()];
    Color::from_rgb_u8(r, g, b)
}

fn pick_row(p: &Pick) -> PickRow {
    PickRow {
        id: p.id.clone().into(),
        name: p.name.clone().into(),
        initials: initials(&p.name).into(),
        tint: tint(p.tint),
        selected: p.selected,
    }
}

fn strings(v: &[String]) -> ModelRc<SharedString> {
    ModelRc::from(Rc::new(VecModel::from(
        v.iter().map(SharedString::from).collect::<Vec<_>>(),
    )))
}

/// A QR code as a Slint image (Ink modules on white, 4-module quiet zone).
/// Medium error correction, or Low for codes too long for it (the sealed
/// recovery share).
pub fn qr_image(text: &str) -> Image {
    let Ok(qr) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium)
        .or_else(|_| qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Low))
    else {
        return Image::default();
    };
    let border = 4;
    let size = (qr.size() + 2 * border) as u32;
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(size, size);
    let px = buf.make_mut_slice();
    for y in 0..size as i32 {
        for x in 0..size as i32 {
            let dark = qr.get_module(x - border, y - border);
            let c = if dark {
                Rgb8Pixel::new(0x1C, 0x1F, 0x1D)
            } else {
                Rgb8Pixel::new(0xFF, 0xFF, 0xFF)
            };
            px[(y as u32 * size + x as u32) as usize] = c;
        }
    }
    Image::from_rgb8(buf)
}

/// What the window sent to the vault, and what the vault says it handled.
#[derive(Default)]
pub struct Ledger {
    sent: u32,
    /// The last command sent that isn't [`Cmd::quiet`].
    loud: u32,
    /// What the last snapshot says the vault handled.
    handled: u32,
}

/// Whether the vault handled everything the window waits for.
fn caught_up(ledger: &Mutex<Ledger>) -> bool {
    let l = ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (l.loud.wrapping_sub(l.handled) as i32) <= 0
}

/// Commands to the vault: each has the window say it is waiting until the
/// vault handled it ([`waiting`]).
#[derive(Clone)]
pub struct To {
    tx: tokio::sync::mpsc::UnboundedSender<enclave_ipc::Cmd>,
    ledger: Arc<Mutex<Ledger>>,
    ui: slint::Weak<AppWindow>,
}

impl To {
    /// Commands to the vault go to `tx`; the window `ui` is told it is
    /// waiting.
    pub fn new(
        tx: tokio::sync::mpsc::UnboundedSender<enclave_ipc::Cmd>,
        ui: slint::Weak<AppWindow>,
    ) -> Self {
        Self {
            tx,
            ledger: Arc::new(Mutex::new(Ledger::default())),
            ui,
        }
    }

    /// Where the window and the vault's outputs note what was handled.
    pub fn ledger(&self) -> Arc<Mutex<Ledger>> {
        Arc::clone(&self.ledger)
    }

    pub fn send(
        &self,
        cmd: enclave_ipc::Cmd,
    ) -> Result<(), tokio::sync::mpsc::error::SendError<enclave_ipc::Cmd>> {
        {
            let mut l = self
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            l.sent = l.sent.wrapping_add(1);
            if !cmd.quiet() {
                l.loud = l.sent;
            }
        }
        let (ledger, ui) = (self.ledger(), self.ui.clone());
        let _ = ui.upgrade_in_event_loop(move |ui| waiting(&ui, &ledger));
        self.tx.send(cmd)
    }
}

/// How long the vault may take with what it was asked for before the
/// window says it is waiting.
const WAIT_SHOWN: Duration = Duration::from_millis(250);

/// The window says the vault is at something (`AppWindow::vault-busy`)
/// while it hasn't handled what the window last asked for. On the UI
/// thread.
pub fn waiting(ui: &AppWindow, ledger: &Arc<Mutex<Ledger>>) {
    if caught_up(ledger) {
        ui.set_vault_busy(false);
        return;
    }
    let (w, ledger) = (ui.as_weak(), Arc::clone(ledger));
    slint::Timer::single_shot(WAIT_SHOWN, move || {
        if let (Some(ui), false) = (w.upgrade(), caught_up(&ledger)) {
            ui.set_vault_busy(true);
        }
    });
}

/// Push a snapshot into the window.
pub fn apply(ui: &AppWindow, s: &Snapshot, ledger: &Arc<Mutex<Ledger>>) {
    ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .handled = s.handled;
    waiting(ui, ledger);
    ui.set_my_name(s.my_name.clone().into());
    ui.set_my_initials(initials(&s.my_name).into());
    ui.set_my_about(s.my_about.clone().into());
    let mine = s.my_photo.then(|| avatar("me")).flatten();
    ui.set_my_has_photo(mine.is_some());
    ui.set_my_photo(mine.unwrap_or_default());
    if ui.get_my_link().as_str() != s.my_link {
        ui.set_my_link(s.my_link.clone().into());
        ui.set_my_qr(qr_image(&s.my_link));
    }
    ui.set_contacts(ModelRc::from(Rc::new(VecModel::from(
        s.contacts.iter().map(row).collect::<Vec<_>>(),
    ))));
    ui.set_requests(ModelRc::from(Rc::new(VecModel::from(
        s.requests.iter().map(row).collect::<Vec<_>>(),
    ))));
    ui.set_archived(ModelRc::from(Rc::new(VecModel::from(
        s.archived.iter().map(row).collect::<Vec<_>>(),
    ))));
    match &s.current {
        Some(c) => {
            ui.set_current(row(c));
            ui.set_current_id(c.id.clone().into());
        }
        None => ui.set_current_id(SharedString::new()),
    }
    let conversation = s.current.as_ref().map(|c| c.id.clone()).unwrap_or_default();
    let msgs: Vec<MessageRow> = s
        .messages
        .iter()
        .map(|m| {
            let img = if m.image {
                preview(&conversation, m.seq)
            } else {
                None
            };
            (m, img)
        })
        .map(|(m, img)| MessageRow {
            text: m.text.clone().into(),
            rich: crate::format::styled(&m.text, false),
            rich_revealed: crate::format::styled(&m.text, true),
            spoken: crate::format::spoken(&m.text, false).into(),
            spoken_revealed: crate::format::spoken(&m.text, true).into(),
            outgoing: m.outgoing,
            time: m.time.clone().into(),
            status: m.status,
            sender: m.sender.clone().into(),
            seq: m.seq.to_string().into(),
            can_edit: m.can_edit,
            deleted: m.deleted,
            file: m.file.clone().into(),
            picture: m.image,
            poll_state: m.poll_state,
            poll_ours: m.poll_ours,
            pinned: m.pinned,
            contact_name: m.contact_name.clone().into(),
            contact_initials: initials(&m.contact_name).into(),
            contact_known: m.contact_known,
            location: m.location.clone().into(),
            location_label: m.location_label.clone().into(),
            sticker: m.sticker,
            pack_added: m.pack_added,
            voice: m.voice,
            // Every other point of 64: a bubble-sized waveform.
            waveform: ModelRc::from(Rc::new(VecModel::from(
                m.waveform
                    .iter()
                    .step_by(2)
                    .map(|&w| i32::from(w))
                    .collect::<Vec<_>>(),
            ))),
            clip_time: if m.clip_ms > 0 {
                let s = m.clip_ms.div_ceil(1000);
                format!("{}:{:02}", s / 60, s % 60).into()
            } else {
                SharedString::new()
            },
            transcript: m.transcript.clone().into(),
            quoted: m.quoted,
            quote_seq: if m.quote_seq == u64::MAX {
                SharedString::new()
            } else {
                m.quote_seq.to_string().into()
            },
            quote_who: m.quote_who.clone().into(),
            quote_text: m.quote_text.clone().into(),
            forwarded: m.forwarded,
            mentions_me: m.mentions_me,
            poll_anonymous: m.poll_anonymous,
            poll_voters: i32::try_from(m.poll_voters).unwrap_or(i32::MAX),
            my_reaction: m.my_reaction.clone().into(),
            view_once: m.view_once,
            view_once_ready: m.view_once_ready,
            link_title: m.link_title.clone().into(),
            link_description: m.link_description.clone().into(),
            link_site: m.link_site.clone().into(),
            link_image: m.link_image,
            video: m.video,
            voice_time: if m.voice_ms > 0 {
                let s = m.voice_ms.div_ceil(1000);
                format!("{}:{:02}", s / 60, s % 60).into()
            } else {
                SharedString::new()
            },
            poll_options: ModelRc::from(Rc::new(VecModel::from(
                m.poll_options
                    .iter()
                    .enumerate()
                    .map(|(i, t)| crate::PollOption {
                        text: t.clone().into(),
                        count: m.poll_counts.get(i).copied().unwrap_or(0) as i32,
                        mine: m.poll_mine == i as i32 + 1,
                    })
                    .collect::<Vec<_>>(),
            ))),
            has_image: img.is_some(),
            image: img.unwrap_or_default(),
        })
        .collect();
    ui.set_gallery_count(
        s.messages
            .iter()
            .filter(|m| !m.file.is_empty() && !m.deleted)
            .count() as i32,
    );
    ui.set_messages(ModelRc::from(Rc::new(VecModel::from(msgs))));
    ui.set_code_groups(strings(&s.code_groups));
    ui.set_code_words(strings(&s.code_words));
    ui.set_code_words_english(s.code_words_english);
    ui.set_status_line(crate::i18n::tr(&s.status).into());
    ui.set_setup_failed(s.status.starts_with("Couldn't set up your address") || s.setup_unreached);
    ui.set_setup_step(i32::from(s.setup_step));
    ui.set_setup_steps(i32::from(enclave_ipc::SETUP_STEPS));
    // The vault has spoken: the welcome screen may offer setting up.
    ui.set_vault_ready(true);
    ui.set_setup_part(i32::try_from(s.setup_part).unwrap_or(i32::MAX));
    ui.set_setup_parts(i32::try_from(s.setup_parts).unwrap_or(i32::MAX));
    ui.set_setup_left(i32::try_from(s.setup_left).unwrap_or(i32::MAX));
    ui.set_setup_unreached(s.setup_unreached);
    ui.set_recovery_words(strings(&s.recovery_words));
    ui.set_recovery_saved(s.recovery_saved);
    ui.set_words_language(s.words_language.clone().into());
    ui.set_privacy(s.privacy);
    ui.set_finishing(s.finishing);
    ui.set_gap(s.gap);
    ui.set_on_record(s.on_record);
    ui.set_closed(s.closed);
    ui.set_add_error(crate::i18n::tr(&s.add_error).into());
    ui.set_my_username(s.my_username.clone().into());
    ui.set_usernames(s.usernames);
    ui.set_username_error(crate::i18n::tr(&s.username_error).into());
    ui.set_busy(s.busy);
    ui.set_working_invite(s.working_invite);
    ui.set_working_cancel(s.working_cancel);
    ui.set_working_contact(s.working_contact);
    ui.set_working_username(s.working_username);
    ui.set_working_delete(s.working_delete);
    ui.set_working_secure(s.working_secure);
    let pick: Vec<PickRow> = s.pick.iter().map(pick_row).collect();
    ui.set_pick(ModelRc::from(Rc::new(VecModel::from(pick))));
    let devices: Vec<DeviceRow> = s
        .devices
        .iter()
        .map(|d| DeviceRow {
            id: d.id.clone().into(),
            label: d.label.clone().into(),
            detail: d.detail.clone().into(),
            removable: d.removable,
            history_action: d.history_action.clone().into(),
        })
        .collect();
    ui.set_devices(ModelRc::from(Rc::new(VecModel::from(devices))));
    ui.set_link_choices(strings(&s.link_choices));
    ui.set_link_status(crate::i18n::tr(&s.link_status).into());
    ui.set_can_link(s.can_link);
    ui.set_can_join(s.can_join);
    ui.set_has_profile(s.has_profile);
    ui.set_open_failed(s.open_failed);
    if ui.get_join_code().as_str() != s.join_code {
        ui.set_join_code(s.join_code.clone().into());
        if !s.join_code.is_empty() {
            ui.set_join_qr(qr_image(&s.join_code));
        }
    }
    ui.set_join_words(s.join_words.clone().into());
    ui.set_recovery_alert(crate::i18n::tr(&s.recovery_alert).into());
    ui.set_recovery_hold(crate::i18n::tr(&s.recovery_hold).into());
    ui.set_recovery_stopped(s.recovery_stopped);
    ui.set_username_problem(crate::i18n::tr(&s.username_problem).into());
    ui.set_kt_split(crate::i18n::tr(&s.kt_split).into());
    ui.set_route(i32::from(s.route));
    ui.set_fast_route(i32::from(s.fast_route));
    ui.set_tor_blocked(s.tor_blocked);
    ui.set_tor_state(i32::from(s.tor_state));
    ui.set_fast_lane(i32::from(s.fast_lane));
    ui.set_bridges(s.bridges.clone().into());
    ui.set_bridges_error(s.bridges_error.clone().into());
    ui.set_bridges_restart(s.bridges_restart);
    ui.set_clock_skew(crate::i18n::tr(&s.clock_skew).into());
    ui.set_update_release(s.update_release.clone().into());
    ui.set_update_required(i32::from(s.update_required));
    ui.set_build_check(crate::i18n::tr(&s.build_check).into());
    apply_call(ui, s);
    ui.set_new_device(s.new_device.clone().into());
    ui.set_joining(s.joining.join(", ").into());
    ui.set_restore_error(crate::i18n::tr(&s.restore_error).into());
    ui.set_friends(ModelRc::from(Rc::new(VecModel::from(
        s.friends.iter().map(pick_row).collect::<Vec<_>>(),
    ))));
    ui.set_friends_chosen(s.friends.iter().filter(|p| p.selected).count() as i32);
    apply_stories(ui, s);
    ui.set_share_holders(strings(&s.share_holders));
    ui.set_share_threshold(s.share_threshold as i32);
    ui.set_holds_share(s.holds_share);
    if ui.get_share_release().as_str() != s.share_release {
        ui.set_share_release(s.share_release.clone().into());
        if !s.share_release.is_empty() {
            ui.set_share_release_qr(qr_image(&s.share_release));
        }
    }
    ui.set_share_release_words(s.share_release_words.clone().into());
    if ui.get_share_request().as_str() != s.share_request {
        ui.set_share_request(s.share_request.clone().into());
        if !s.share_request.is_empty() {
            ui.set_share_request_qr(qr_image(&s.share_request));
        }
    }
    ui.set_share_request_words(s.share_request_words.clone().into());
    ui.set_pins(strings(&s.pins));
    ui.set_pin_seqs(strings(&s.pin_seqs));
    ui.set_sticker_packs(ModelRc::from(Rc::new(VecModel::from(
        s.sticker_packs
            .iter()
            .map(|p| crate::StickerPackRow {
                id: p.id.clone().into(),
                title: p.title.clone().into(),
                count: p.count as i32,
            })
            .collect::<Vec<_>>(),
    ))));
    let cells: Vec<crate::StickerCell> = s
        .sticker_packs
        .iter()
        .flat_map(|p| {
            (0..p.count).map(move |i| {
                let img = preview(&format!("stickers/{}", p.id), u64::from(i));
                crate::StickerCell {
                    pack: p.id.clone().into(),
                    index: i as i32,
                    has_image: img.is_some(),
                    image: img.unwrap_or_default(),
                }
            })
        })
        .collect();
    ui.set_sticker_cells(ModelRc::from(Rc::new(VecModel::from(cells))));
    ui.set_unlock_error(crate::i18n::tr(&s.unlock_error).into());
    ui.set_can_lock(s.can_lock);
    ui.set_pin_lock(s.pin_lock);
    ui.set_server_backup(s.server_backup);
    ui.set_server_backup_at(s.server_backup_at.clone().into());
    ui.set_backup_check(crate::i18n::tr(&s.backup_check).into());
    apply_servers(ui, s);
    ui.set_file_keys(s.file_keys);
    ui.set_phone(cfg!(not(desktop)));
    ui.set_biometric(s.biometric.clone().into());
    ui.set_biometric_on(s.biometric_on);
    ui.set_pin_length(i32::from(s.pin_length));
    if ui.get_screen_security() != s.screen_security {
        ui.set_screen_security(s.screen_security);
        apply_screen_security(ui);
    }
    ui.set_app_lock(s.app_lock);
    ui.set_lock_timeout(i32::try_from(s.lock_timeout).unwrap_or(i32::MAX));
    ui.set_close_after(i32::try_from(s.close_after).unwrap_or(i32::MAX));
    ui.set_invites(s.invites as i32);
    ui.set_typing_setting(s.typing_setting);
    ui.set_receipts_setting(s.receipts_setting);
    ui.set_link_previews(s.link_previews);
    ui.set_gif_search(s.gif_search);
    ui.set_typing(s.typing);
    ui.set_typing_who(s.typing_who.clone().into());
    ui.set_sandbox_weak(s.sandbox_weak);
    ui.set_announcement_only(s.announcement_only);
    let folders: Vec<FolderRow> = s
        .folders
        .iter()
        .map(|f| FolderRow {
            name: f.into(),
            on: s.current_folders.contains(f),
        })
        .collect();
    ui.set_folders(ModelRc::from(Rc::new(VecModel::from(folders))));
    ui.set_folder(s.folder.clone().into());
    ui.set_can_change_words(s.can_change_words);
    ui.set_removed(s.removed);
    ui.set_has_root_pin(s.has_root_pin);
    ui.set_securing(s.securing);
    ui.set_previews(s.previews);
    ui.set_transcription(i32::from(s.transcription));
    ui.set_transcription_percent(i32::from(s.transcription_percent));
    ui.set_transcription_error(crate::i18n::tr(&s.transcription_error).into());
    ui.set_pin_error(crate::i18n::tr(&s.pin_error).into());
    ui.set_held_moves(s.held_moves.join(", ").into());
    ui.set_words_pending(s.words_pending);
    ui.set_moved(i32::from(s.moved));
    ui.set_members(ModelRc::from(Rc::new(VecModel::from(
        s.members.iter().map(row).collect::<Vec<_>>(),
    ))));
    ui.set_group_admin(s.group_admin);
    ui.set_addable(ModelRc::from(Rc::new(VecModel::from(
        s.addable.iter().map(pick_row).collect::<Vec<_>>(),
    ))));
    ui.set_timer(s.timer as i32);
    ui.set_search_results(ModelRc::from(Rc::new(VecModel::from(
        s.search.iter().map(row).collect::<Vec<_>>(),
    ))));
    if ui.get_meet_code().as_str() != s.meet_code {
        ui.set_meet_code(s.meet_code.clone().into());
        if !s.meet_code.is_empty() {
            ui.set_meet_qr(qr_image(&s.meet_code));
        }
    }
    // The Seal closes when both have scanned: a haptic pulse with it.
    if ui.get_meet_words().is_empty() && !s.meet_words.is_empty() {
        enclave_platform::window::haptic(enclave_platform::window::Haptic::SealClosed);
    }
    ui.set_meet_words(s.meet_words.clone().into());
    ui.set_meet_name(s.meet_name.clone().into());
    ui.set_meet_error(crate::i18n::tr(&s.meet_error).into());
    ui.set_meet_done(s.meet_done.clone().into());
    if s.locked {
        if ui.get_screen() != Screen::Locked {
            ui.set_screen(Screen::Locked);
        }
    } else if !s.my_name.is_empty() && ui.get_screen() != Screen::Main {
        ui.set_screen(Screen::Main);
    }
}

/// The server picker and what it says about the home server and the open
/// group's.
fn apply_servers(ui: &AppWindow, s: &Snapshot) {
    let named = |id: &str| -> String {
        s.servers.iter().find(|v| v.id == id).map_or_else(
            || format!("a server not in the list ({})", &id[..id.len().min(8)]),
            |v| v.domain.clone(),
        )
    };
    let votes = |id: &str| -> i32 {
        s.group_votes
            .iter()
            .filter_map(|v| v.split_once(':'))
            .find(|(h, _)| *h == id)
            .and_then(|(_, n)| n.parse().ok())
            .unwrap_or(0)
    };
    ui.set_servers(ModelRc::from(Rc::new(VecModel::from(
        s.servers
            .iter()
            .map(|v| crate::ServerOption {
                id: v.id.clone().into(),
                domain: v.domain.clone().into(),
                operator: v.operator.clone().into(),
                votes: votes(&v.id),
            })
            .collect::<Vec<_>>(),
    ))));
    ui.set_home_id(s.home.clone().into());
    ui.set_home_label(
        if s.home.is_empty() {
            String::new()
        } else {
            match s.servers.iter().find(|v| v.id == s.home) {
                Some(v) => format!("{}, run by {}", v.domain, v.operator),
                None => named(&s.home),
            }
        }
        .into(),
    );
    ui.set_moving(s.moving);
    ui.set_can_move(s.can_move);
    ui.set_group_host(s.group_host.clone().into());
    ui.set_group_admins(i32::try_from(s.group_admins).unwrap_or(i32::MAX));
    ui.set_group_host_label(
        if s.group_host.is_empty() {
            String::new()
        } else {
            format!(
                "This group's messages are kept on {}.",
                named(&s.group_host)
            )
        }
        .into(),
    );
    ui.set_group_vote_label(
        if s.group_vote.is_empty() {
            String::new()
        } else {
            format!(" You voted to move it to {}.", named(&s.group_vote))
        }
        .into(),
    );
}

/// Apply a one-off reset from the vault.
pub fn apply_effect(ui: &AppWindow, e: Effect) {
    match e {
        Effect::ContactAdded => {
            ui.set_sheet(Sheet::None);
            ui.set_add_link("".into());
            ui.set_add_text("".into());
        }
        Effect::GroupCreated => {
            ui.set_sheet(Sheet::None);
            ui.set_group_name("".into());
        }
        Effect::UsernameClaimed => ui.set_username_input("".into()),
        Effect::RemovalDone => ui.set_confirm_remove("".into()),
        Effect::PassphraseChanged => ui.set_new_passphrase("".into()),
        Effect::LeftGroup => {
            ui.set_sheet(Sheet::None);
            ui.set_current_id("".into());
        }
        Effect::Erased => {
            ui.set_sheet(Sheet::None);
            ui.set_current_id("".into());
            ui.set_screen(Screen::Welcome);
        }
        Effect::PollCreated => {
            ui.set_sheet(Sheet::None);
            for set in [
                AppWindow::set_poll_question,
                AppWindow::set_poll_a,
                AppWindow::set_poll_b,
                AppWindow::set_poll_c,
                AppWindow::set_poll_d,
            ] {
                set(ui, "".into());
            }
        }
        Effect::FileSent => {
            ui.set_sheet(Sheet::None);
            ui.set_attach_path("".into());
            ui.set_attach_caption("".into());
        }
    }
}

/// Keep the window out of screen capture, or not, as the profile says
/// (`docs/14-storage.md` §5; nothing to do on Linux).
pub fn apply_screen_security(ui: &AppWindow) {
    #[cfg(desktop)]
    {
        let on = ui.get_screen_security();
        let done = enclave_platform::window::exclude_from_capture(
            &slint::ComponentHandle::window(ui).window_handle(),
            on,
        );
        // Windows before 10 version 2004 has no WDA_EXCLUDEFROMCAPTURE:
        // say so rather than promise it (PC-44).
        ui.set_capture_failed(cfg!(windows) && on && !done);
    }
    #[cfg(not(desktop))]
    enclave_platform::phone::set_screen_security(ui.get_screen_security());
}

/// The open-source notices (`cargo xtask licenses`), one entry per licence
/// text with the packages under it.
pub fn licences() -> ModelRc<crate::LicenceEntry> {
    const NOTICES: &str = include_str!("../licenses.txt");
    let mut parts = NOTICES.split("\n=== ");
    let intro = parts.next().unwrap_or_default().trim();
    let mut rows = vec![crate::LicenceEntry {
        title: "Enclave".into(),
        text: intro.into(),
    }];
    rows.extend(parts.map(|p| {
        let (title, text) = p.split_once('\n').unwrap_or((p, ""));
        crate::LicenceEntry {
            title: title.into(),
            text: text.trim().into(),
        }
    }));
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

/// The call screen.
fn apply_call(ui: &AppWindow, s: &Snapshot) {
    let c = &s.call;
    ui.set_call_state(i32::from(c.state));
    ui.set_call_name(c.name.clone().into());
    ui.set_call_initials(initials(&c.name).into());
    let t = s
        .contacts
        .iter()
        .find(|r| r.id == c.conversation)
        .map_or(0, |r| r.tint);
    ui.set_call_tint(tint(t));
    ui.set_call_video(c.video);
    ui.set_call_muted(c.muted);
    ui.set_call_camera(c.camera);
    ui.set_call_direct_asked(c.direct_asked);
    ui.set_call_direct(c.direct);
    ui.set_call_group(c.group);
    ui.set_call_hand(c.hand);
    ui.set_call_cameras_full(c.cameras_full);
    ui.set_call_screen(c.screen);
    ui.set_current_call_live(
        c.live_groups
            .iter()
            .any(|g| s.current.as_ref().is_some_and(|r| &r.id == g)),
    );
    // Pictures come between snapshots (`Out::CallTile`): kept per person.
    let old = ui.get_call_peers();
    let tiles: Vec<crate::CallPeerTile> = c
        .peers
        .iter()
        .map(|p| {
            let id = i32::from_ne_bytes(p.id.to_ne_bytes());
            let before = (0..old.row_count())
                .filter_map(|i| old.row_data(i))
                .find(|t| t.id == id);
            crate::CallPeerTile {
                id,
                name: p.name.clone().into(),
                initials: initials(&p.name).into(),
                tint: tint(p.id as usize),
                hand: p.hand,
                reaction: p.reaction.clone().into(),
                has_picture: before.as_ref().is_some_and(|t| t.has_picture),
                picture: before.map(|t| t.picture).unwrap_or_default(),
            }
        })
        .collect();
    ui.set_call_peers(ModelRc::from(Rc::new(VecModel::from(tiles))));
    ui.set_call_link(c.link.clone().into());
    let knocks: Vec<crate::CallPeerTile> = c
        .knocks
        .iter()
        .map(|k| crate::CallPeerTile {
            id: i32::from_ne_bytes(k.id.to_ne_bytes()),
            name: k.name.clone().into(),
            initials: initials(&k.name).into(),
            tint: tint(k.id as usize),
            ..Default::default()
        })
        .collect();
    ui.set_call_knocks(ModelRc::from(Rc::new(VecModel::from(knocks))));
    ui.set_call_words(c.words.clone().into());
    ui.set_call_note(crate::i18n::tr(&c.error).into());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let elapsed = if c.connected_at > 0 {
        now.saturating_sub(c.connected_at)
    } else {
        0
    };
    ui.set_call_elapsed(i32::try_from(elapsed).unwrap_or(0));
}

#[cfg(test)]
mod tests {
    use super::{Ledger, caught_up};
    use std::sync::Mutex;

    fn ledger(loud: u32, handled: u32) -> Mutex<Ledger> {
        Mutex::new(Ledger {
            sent: loud,
            loud,
            handled,
        })
    }

    /// The window waits for what it asked for until the vault handled the
    /// last of it, and for nothing before anything was asked (the first
    /// snapshot used to have the window say it was waiting).
    #[test]
    fn waiting_until_the_last_asked_for_is_handled() {
        assert!(caught_up(&ledger(0, 0)));
        assert!(!caught_up(&ledger(3, 2)));
        assert!(caught_up(&ledger(3, 3)));
        // A quiet one handled after: still nothing waited for.
        assert!(caught_up(&ledger(3, 4)));
    }
}
