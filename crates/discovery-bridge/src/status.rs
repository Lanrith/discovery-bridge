use anyhow::{Result, ensure};
use discovery_core::Name;
use discovery_policy::Diagnostics;
use discovery_transport::{authorize_local, read, wall, write};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};

pub type Query = (String, oneshot::Sender<Value>);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Get {
    schema: u8,
    nonce: String,
}
pub fn name(n: &Name) -> String {
    let mut text = String::new();
    for label in n.labels() {
        for &b in label {
            if b.is_ascii_graphic() && !matches!(b, b'.' | b'\\') {
                text.push(b as char)
            } else {
                text.push_str(&format!("\\{b:03}"))
            }
        }
        text.push('.');
    }
    text
}
pub async fn serve(d: Diagnostics, tx: mpsc::Sender<Query>) -> Result<()> {
    if let Ok(m) = d.socket.symlink_metadata() {
        ensure!(
            m.file_type().is_socket() && UnixStream::connect(&d.socket).await.is_err(),
            "IPC path in use"
        );
        std::fs::remove_file(&d.socket)?;
    }
    let listener = UnixListener::bind(&d.socket)?;
    std::fs::set_permissions(&d.socket, std::fs::Permissions::from_mode(0o660))?;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_)=tasks.join_next()=>{}
            result=listener.accept()=>{
                let (mut stream,_)=result?;
                if tasks.len()>=4 || authorize_local(&stream,d.uid).is_err(){continue}
                let tx=tx.clone();
                tasks.spawn(async move{
                    let _=timeout(Duration::from_secs(2),async{
                        let get:Get=read(&mut stream).await?;
                        ensure!(get.schema==2 && (1..=128).contains(&get.nonce.len()),"diagnostic query");
                        let (reply,rx)=oneshot::channel();
                        ensure!(tx.try_send((get.nonce,reply)).is_ok(),"diagnostics capacity");
                        write(&mut stream,&rx.await?).await
                    }).await;
                });
            }
        }
    }
}
pub async fn fetch(socket: &Path, uid: u32) -> Result<()> {
    let mut stream = UnixStream::connect(socket).await?;
    authorize_local(&stream, uid)?;
    let nonce = wall()?.to_string();
    write(&mut stream, &json!({"schema":2,"nonce":nonce})).await?;
    let reply: Value = read(&mut stream).await?;
    ensure!(reply["nonce"] == nonce, "diagnostic response");
    println!("{reply}");
    Ok(())
}
