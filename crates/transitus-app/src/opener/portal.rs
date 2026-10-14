//! The "Open with" chooser of the XDG desktop portal (see `opener`): `OpenURI.OpenFile` with
//! `ask` set, which shows the desktop's own application chooser.

use std::io;
use std::path::Path;

use ashpd::Error;
use ashpd::desktop::ResponseError;
use ashpd::desktop::open_uri::OpenFileRequest;

use super::OpenWith;

/// Asks the portal to let the user choose the application for `path`. A desktop without the
/// portal answers [`OpenWith::Unavailable`]; a chooser the user dismisses is not an error.
pub async fn choose_application(path: &Path) -> io::Result<OpenWith> {
    let file = std::fs::File::open(path)?;
    let sent = OpenFileRequest::default().ask(true).send_file(&file).await;
    match sent.and_then(|request| request.response()) {
        Ok(()) | Err(Error::Response(ResponseError::Cancelled)) => Ok(OpenWith::Chosen),
        Err(Error::PortalNotFound(_) | Error::Zbus(_)) => Ok(OpenWith::Unavailable),
        Err(error) => Err(io::Error::other(error)),
    }
}
