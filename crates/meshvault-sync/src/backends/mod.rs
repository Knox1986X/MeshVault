pub mod dropbox;
pub mod google_drive;
pub mod local;
pub mod s3;
pub mod terabox;
pub mod webdav;

pub use dropbox::{DropboxBackend, DropboxConfig};
pub use google_drive::{GoogleDriveBackend, GoogleDriveConfig};
pub use local::LocalFsBackend;
pub use s3::{S3Backend, S3Config};
pub use terabox::{TeraBoxBackend, TeraBoxConfig, TeraBoxMode};
pub use webdav::{WebDavBackend, WebDavConfig};
