//! Portable source controls only; no Job, native owner or socket fixture.
use quote::ToTokens;
use syn::{parse::Parser, visit::Visit};

const SOURCE: &str = include_str!("client.rs");

fn method(source: &str, name: &str) -> Option<syn::ImplItemFn> {
    syn::parse_file(source)
        .ok()?
        .items
        .into_iter()
        .find_map(|item| {
            let syn::Item::Impl(item) = item else {
                return None;
            };
            if item.trait_.is_some()
                || item.self_ty.to_token_stream().to_string() != "UnadmittedScheduledBackupClient"
            {
                return None;
            }
            item.items.into_iter().find_map(|item| match item {
                syn::ImplItem::Fn(item) if item.sig.ident == name => Some(item),
                _ => None,
            })
        })
}

fn expr(source: &str) -> String {
    let expression = syn::parse_str::<syn::Expr>(source).unwrap();
    match expression {
        syn::Expr::Call(call) => call_text(&call),
        other => other.to_token_stream().to_string(),
    }
}

fn call_text(call: &syn::ExprCall) -> String {
    let mut call = call.clone();
    call.args.pop_punct();
    call.to_token_stream().to_string()
}

#[derive(Default)]
struct Events {
    ordered: Vec<String>,
    functions: Vec<String>,
    methods: Vec<String>,
    macros: Vec<String>,
    assignments: Vec<String>,
    tries: usize,
    returns: usize,
    byte_bindings: usize,
    bad_macro: bool,
}

impl<'ast> Visit<'ast> for Events {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.ordered.push(call_text(node));
        self.functions.push(node.func.to_token_stream().to_string());
        syn::visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.ordered.push(node.to_token_stream().to_string());
        self.methods.push(node.method.to_string());
        syn::visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.ordered.push(node.to_token_stream().to_string());
        self.assignments.push(node.to_token_stream().to_string());
        syn::visit::visit_expr_assign(self, node);
    }
    fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
        self.tries += 1;
        syn::visit::visit_expr_try(self, node);
    }
    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        self.returns += 1;
        syn::visit::visit_expr_return(self, node);
    }
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if matches!(&node.pat, syn::Pat::Ident(pat) if pat.ident=="bytes") {
            self.byte_bindings += 1;
        }
        syn::visit::visit_local(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.macros.push(node.path.to_token_stream().to_string());
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        match parser.parse2(node.tokens.clone()) {
            Ok(args) => {
                for arg in args {
                    self.visit_expr(&arg);
                }
            }
            Err(_) => self.bad_macro = true,
        }
    }
}

fn events(function: &syn::ImplItemFn) -> Events {
    let mut events = Events::default();
    events.visit_block(&function.block);
    events
}

fn ordered(events: &[String], expected: &[&str]) -> bool {
    let mut previous = None;
    for expected in expected {
        let expected = expr(expected);
        let found = events
            .iter()
            .enumerate()
            .filter(|(_, e)| **e == expected)
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        let [at] = found.as_slice() else {
            return false;
        };
        if previous.is_some_and(|previous| previous >= *at) {
            return false;
        }
        previous = Some(*at);
    }
    true
}

fn fixed_hello(source: &str) -> bool {
    let Some(function) = method(source, "connect_and_send_hello") else {
        return false;
    };
    let e = events(&function);
    let allowed_functions = [
        "net :: socket_with",
        "Some",
        "File :: from",
        "configure",
        "require_idle_socket_profile",
        "net :: connect",
        "net :: SocketAddrUnix :: new",
        "protocol :: nonce",
        "requester :: encode_hello_data",
        "net :: send",
        "wait",
        "Err",
    ];
    let allowed_methods = [
        "check_window",
        "is_none",
        "as_ref",
        "ok_or_else",
        "check_socket",
        "clone",
        "len",
        "into",
    ];
    let assignments = [
        "self.socket=Some(File::from(socket))",
        "self.progress=Progress::SocketHeld",
        "self.progress=Progress::Connected",
        "self.progress=Progress::HelloAttempted",
        "self.requester_nonce=Some(protocol::nonce(\"scheduled-backup-client-hello\")?)",
        "self.progress=Progress::HelloSent",
    ]
    .map(expr);
    !e.bad_macro
        && e.byte_bindings == 1
        && e.assignments == assignments
        && e.functions.iter().filter(|f| *f == "net :: send").count() == 1
        && e.functions
            .iter()
            .filter(|f| *f == "net :: socket_with")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|f| *f == "protocol :: nonce")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|f| *f == "requester :: encode_hello_data")
            .count()
            == 1
        && e.functions
            .iter()
            .all(|f| allowed_functions.contains(&f.as_str()))
        && e.methods
            .iter()
            .all(|m| allowed_methods.contains(&m.as_str()))
        && e.macros
            .iter()
            .all(|m| ["ensure", "anyhow :: anyhow"].contains(&m.as_str()))
        && function.sig.inputs.len() == 1
        && closed_send_loop(&function)
        && ordered(
            &e.ordered,
            &[
                "net::socket_with(AddressFamily::UNIX,SocketType::SEQPACKET,SocketFlags::CLOEXEC|SocketFlags::NONBLOCK,None)",
                "self.socket = Some(File::from(socket))",
                "configure(socket)",
                "net::connect(socket, &net::SocketAddrUnix::new(PATH)?)",
                "self.progress = Progress::HelloAttempted",
                "protocol::nonce(\"scheduled-backup-client-hello\")",
                "requester::encode_hello_data(self.requester_nonce.as_ref().ok_or_else(|| anyhow::anyhow!(\"backup_client_nonce_missing\"))?.clone())",
                "net::send(socket, &bytes, SendFlags::DONTWAIT|SendFlags::NOSIGNAL)",
                "self.progress = Progress::HelloSent",
            ],
        )
        && function.block.to_token_stream().to_string().contains(
            &syn::parse_str::<syn::Stmt>(
                "ensure!(count == bytes.len(), \"backup_client_partial_hello\");",
            )
            .unwrap()
            .to_token_stream()
            .to_string(),
        )
        && e.ordered
            .iter()
            .filter(|s| **s == expr("wait(socket, PollFlags::OUT, &mut self.original)"))
            .count()
            == 1
}

fn closed_send_loop(function: &syn::ImplItemFn) -> bool {
    let loops = function
        .block
        .stmts
        .iter()
        .filter_map(|s| match s {
            syn::Stmt::Expr(syn::Expr::Loop(l), None) => Some(l),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [loop_] = loops.as_slice() else {
        return false;
    };
    if !loop_.attrs.is_empty() || loop_.label.is_some() || loop_.body.stmts.len() != 3 {
        return false;
    }
    let first: syn::Stmt = syn::parse_quote!(self.check_window()?;);
    let socket: syn::Stmt = syn::parse_quote!(let socket=self.socket.as_ref().ok_or_else(||anyhow::anyhow!("backup_client_socket_missing"))?;);
    if loop_.body.stmts[0].to_token_stream().to_string() != first.to_token_stream().to_string()
        || loop_.body.stmts[1].to_token_stream().to_string() != socket.to_token_stream().to_string()
    {
        return false;
    }
    let syn::Stmt::Expr(syn::Expr::Match(m), None) = &loop_.body.stmts[2] else {
        return false;
    };
    let syn::Expr::Call(send) = &*m.expr else {
        return false;
    };
    if !m.attrs.is_empty()
        || m.arms.len() != 3
        || call_text(send)
            != expr("net::send(socket,&bytes,SendFlags::DONTWAIT|SendFlags::NOSIGNAL)")
    {
        return false;
    }
    let patterns = [
        "Ok(count)",
        "Err(rustix::io::Errno::AGAIN|rustix::io::Errno::INTR)",
        "Err(error)",
    ];
    for (arm, pattern) in m.arms.iter().zip(patterns) {
        if !arm.attrs.is_empty()
            || arm.guard.is_some()
            || arm.pat.to_token_stream().to_string()
                != syn::Pat::parse_single
                    .parse_str(pattern)
                    .unwrap()
                    .to_token_stream()
                    .to_string()
        {
            return false;
        }
    }
    let success: syn::Block = syn::parse_quote!({
        ensure!(count == bytes.len(), "backup_client_partial_hello");
        break;
    });
    if m.arms[0].body.to_token_stream().to_string() != success.to_token_stream().to_string() {
        return false;
    }
    let wait = match &*m.arms[1].body {
        syn::Expr::Block(b)
            if b.attrs.is_empty() && b.label.is_none() && b.block.stmts.len() == 1 =>
        {
            match &b.block.stmts[0] {
                syn::Stmt::Expr(e, _) => e,
                _ => return false,
            }
        }
        body => body,
    };
    wait.to_token_stream().to_string() == expr("wait(socket,PollFlags::OUT,&mut self.original)?")
        && m.arms[2].body.to_token_stream().to_string() == expr("return Err(error.into())")
}

fn change_send_arm(
    source: &str,
    index: usize,
    pattern: &str,
    body: &str,
    remove_terminal: bool,
) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut changed = 0;
    for item in &mut file.items {
        let syn::Item::Impl(i) = item else {
            continue;
        };
        if i.trait_.is_some()
            || i.self_ty.to_token_stream().to_string() != "UnadmittedScheduledBackupClient"
        {
            continue;
        }
        for item in &mut i.items {
            let syn::ImplItem::Fn(f) = item else {
                continue;
            };
            if f.sig.ident != "connect_and_send_hello" {
                continue;
            }
            for statement in &mut f.block.stmts {
                let syn::Stmt::Expr(syn::Expr::Loop(l), None) = statement else {
                    continue;
                };
                let syn::Stmt::Expr(syn::Expr::Match(m), None) = &mut l.body.stmts[2] else {
                    panic!("actual send match missing");
                };
                m.arms[index].pat = syn::Pat::parse_single.parse_str(pattern).unwrap();
                m.arms[index].body = Box::new(syn::parse_str(body).unwrap());
                if remove_terminal {
                    assert_eq!(m.arms.len(), 3);
                    m.arms.pop();
                }
                changed += 1;
            }
        }
    }
    assert_eq!(changed, 1, "actual send arm target");
    file.to_token_stream().to_string()
}

fn retained_factory(source: &str) -> bool {
    let Some(function) = method(source, "connect_hello") else {
        return false;
    };
    let e = events(&function);
    let producers = [
        ("requested", "client.connect_and_send_hello()"),
        ("socket_post", "client.check_socket()"),
        ("clock_post", "client.original.remaining().map(|_| ())"),
    ];
    let mut previous = None;
    for (name, expected) in producers {
        let Some(at) = caught_producer(&function, name, expected) else {
            return false;
        };
        if previous.is_some_and(|p| p >= at) {
            return false;
        }
        previous = Some(at);
    }
    function.sig.inputs.is_empty()
        && e.tries == 2
        && e.returns == 0
        && e.assignments.is_empty()
        && e.functions.iter().all(|f| {
            [
                "NativeAcquisition :: begin",
                "std :: process :: id",
                "std :: thread :: current",
                "std :: panic :: catch_unwind",
                "std :: panic :: AssertUnwindSafe",
                "settle",
                "Ok",
            ]
            .contains(&f.as_str())
        })
        && e.methods.iter().all(|m| {
            [
                "id",
                "connect_and_send_hello",
                "check_socket",
                "remaining",
                "map",
                "refuse",
            ]
            .contains(&m.as_str())
        })
        && e.macros.iter().all(|m| m == "matches")
        && !e
            .methods
            .iter()
            .any(|m| ["take", "replace", "clear"].contains(&m.as_str()))
        && e.functions
            .iter()
            .filter(|f| *f == "NativeAcquisition :: begin")
            .count()
            == 1
        && e.functions
            .iter()
            .filter(|f| *f == "std :: panic :: catch_unwind")
            .count()
            == 3
        && ordered(
            &e.ordered,
            &[
                "NativeAcquisition::begin(5)",
                "client.connect_and_send_hello()",
                "client.check_socket()",
                "client.original.remaining()",
                "settle(requested, socket_post, clock_post)",
                "Ok(client)",
            ],
        )
        && function
            .block
            .to_token_stream()
            .to_string()
            .contains("socket : None")
        && function
            .block
            .to_token_stream()
            .to_string()
            .contains("original ,")
}

fn caught_producer(function: &syn::ImplItemFn, name: &str, expected: &str) -> Option<usize> {
    let found = function
        .block
        .stmts
        .iter()
        .enumerate()
        .filter_map(|(at, statement)| {
            let syn::Stmt::Local(local) = statement else {
                return None;
            };
            if !matches!(&local.pat,syn::Pat::Ident(pat) if pat.ident==name) {
                return None;
            }
            let init = local.init.as_ref()?;
            if init.diverge.is_some() {
                return None;
            }
            let syn::Expr::Call(catch) = &*init.expr else {
                return None;
            };
            if catch.func.to_token_stream().to_string() != "std :: panic :: catch_unwind"
                || catch.args.len() != 1
            {
                return None;
            }
            let syn::Expr::Call(safe) = catch.args.first()? else {
                return None;
            };
            if safe.func.to_token_stream().to_string() != "std :: panic :: AssertUnwindSafe"
                || safe.args.len() != 1
            {
                return None;
            }
            let syn::Expr::Closure(closure) = safe.args.first()? else {
                return None;
            };
            if !closure.inputs.is_empty() || closure.asyncness.is_some() {
                return None;
            }
            let body = match &*closure.body {
                syn::Expr::Block(block)
                    if block.attrs.is_empty()
                        && block.label.is_none()
                        && block.block.stmts.len() == 1 =>
                {
                    match &block.block.stmts[0] {
                        syn::Stmt::Expr(expr, None) => expr,
                        _ => return None,
                    }
                }
                body => body,
            };
            (body.to_token_stream().to_string() == expr(expected)).then_some(at)
        })
        .collect::<Vec<_>>();
    match found.as_slice() {
        [at] => Some(*at),
        _ => None,
    }
}

fn same_local_original(source: &str) -> bool {
    let Some(window) = method(source, "check_window") else {
        return false;
    };
    let expected: syn::Block = syn::parse_quote!({
        ensure!(
            self.progress != Progress::Refused
                && self.process == std::process::id()
                && self.thread == std::thread::current().id(),
            "backup_client_owner_changed_or_refused"
        );
        self.original.remaining().map(|_| ())
    });
    let Some(refuse) = method(source, "refuse") else {
        return false;
    };
    let negative: syn::Block = syn::parse_quote!({
        self.progress = Progress::Refused;
        self.original.refuse();
    });
    let mut all = Events::default();
    all.visit_file(&syn::parse_file(source).unwrap());
    window.block.to_token_stream().to_string() == expected.to_token_stream().to_string()
        && refuse.block.to_token_stream().to_string() == negative.to_token_stream().to_string()
        && all
            .functions
            .iter()
            .filter(|f| *f == "NativeAcquisition :: begin")
            .count()
            == 1
        && all
            .ordered
            .iter()
            .filter(|e| e.starts_with("self . socket ="))
            .count()
            == 1
}

fn replace_body(source: &str, name: &str, body: &str) -> String {
    let mut file = syn::parse_file(source).unwrap();
    let mut count = 0;
    for item in &mut file.items {
        let syn::Item::Impl(item) = item else {
            continue;
        };
        if item.trait_.is_some()
            || item.self_ty.to_token_stream().to_string() != "UnadmittedScheduledBackupClient"
        {
            continue;
        }
        for item in &mut item.items {
            if let syn::ImplItem::Fn(function) = item {
                if function.sig.ident == name {
                    function.block = syn::parse_str(body).unwrap();
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 1, "actual method mutation target {name}");
    file.to_token_stream().to_string()
}

#[test]
fn actual_unadmitted_client_installs_one_fixed_socket_and_spends_hello_before_sending() {
    assert!(fixed_hello(SOURCE));
    for (old, new) in [
        ("self.socket = Some(File::from(socket));", "drop(socket);"),
        (
            "SocketAddrUnix::new(PATH)",
            "SocketAddrUnix::new(other_path)",
        ),
        (
            "self.progress = Progress::HelloAttempted;",
            "self.progress = Progress::Connected;",
        ),
        ("requester::encode_hello_data(", "other_encoder("),
        (
            "SendFlags::DONTWAIT | SendFlags::NOSIGNAL",
            "SendFlags::DONTWAIT",
        ),
        ("count == bytes.len()", "true"),
        (
            "wait(socket, PollFlags::OUT, &mut self.original)",
            "wait(socket, PollFlags::OUT, &mut replacement)",
        ),
    ] {
        assert_eq!(SOURCE.matches(old).count(), 1, "mutation target {old}");
        assert!(
            !fixed_hello(&SOURCE.replacen(old, new, 1)),
            "mutation {old}"
        );
    }
    let moved = SOURCE
        .replacen("self.socket = Some(File::from(socket));", "", 1)
        .replacen(
            "configure(socket)?;",
            "configure(socket)?; self.socket = Some(File::from(socket));",
            1,
        );
    assert!(!fixed_hello(&moved));
    let reset = SOURCE.replacen(
        "loop {",
        "loop { let bytes = vec![0]; self.original = NativeAcquisition::begin(5)?;",
        1,
    );
    assert!(!fixed_hello(&reset));
    // A differently flagged duplicate must not hide behind the original exact
    // send. Bind the count of ALL real net::send calls, not just one spelling.
    let duplicate = SOURCE.replacen(
        "                    break;",
        "net::send(socket, &bytes, SendFlags::DONTWAIT)?; break;",
        1,
    );
    assert!(!fixed_hello(&duplicate));
    let changed = SOURCE.replacen("        loop {", "bytes[0]=0; loop {", 1);
    assert!(!fixed_hello(&changed));
    assert!(!fixed_hello(&change_send_arm(
        SOURCE,
        1,
        "Err(_)",
        "{wait(socket,PollFlags::OUT,&mut self.original)?;}",
        true
    )));
    assert!(!fixed_hello(&change_send_arm(
        SOURCE, 2, "Err(_)", "continue", false
    )));
    assert!(!fixed_hello(&change_send_arm(
        SOURCE,
        0,
        "Ok(count)",
        "{if count!=bytes.len(){continue;}ensure!(count==bytes.len(),\"backup_client_partial_hello\");break;}",
        false
    )));
}

#[test]
fn actual_unadmitted_factory_runs_both_retained_posts_before_primary_settlement() {
    assert!(retained_factory(SOURCE));
    for (old, new) in [
        (
            "NativeAcquisition::begin(5)",
            "NativeAcquisition::begin(60)",
        ),
        (
            "client.connect_and_send_hello()",
            "client.connect_and_send_hello()?; Ok(())",
        ),
        ("client.check_socket()", "Ok(())"),
        ("client.original.remaining().map(|_| ())", "Ok(())"),
        (
            "settle(requested, socket_post, clock_post)",
            "settle(requested, clock_post, socket_post)",
        ),
    ] {
        assert_eq!(SOURCE.matches(old).count(), 1, "mutation target {old}");
        assert!(
            !retained_factory(&SOURCE.replacen(old, new, 1)),
            "mutation {old}"
        );
    }
    let early = SOURCE.replacen("let socket_post =", "requested?; let socket_post =", 1);
    assert!(!retained_factory(&early));
    let dropped = SOURCE.replacen(
        "let socket_post =",
        "drop(client.socket.take()); let socket_post =",
        1,
    );
    assert!(!retained_factory(&dropped));
    for replacement in [
        "client.socket=None; let socket_post =",
        "let alias=&mut client; alias.socket=None; let socket_post =",
        "std::mem::replace(&mut client.socket,None); let socket_post =",
    ] {
        assert!(!retained_factory(&SOURCE.replacen(
            "let socket_post =",
            replacement,
            1
        )));
    }
}

#[test]
fn actual_unadmitted_window_keeps_its_same_original_and_refusal_never_clears_the_socket() {
    assert!(same_local_original(SOURCE));
    for body in [
        "{ Ok(()) }",
        "{ self.original = NativeAcquisition::begin(5)?; self.original.remaining().map(|_| ()) }",
        "{ self.original.remaining().map(|_| ()) }",
    ] {
        assert!(!same_local_original(&replace_body(
            SOURCE,
            "check_window",
            body
        )));
    }
    assert!(!same_local_original(&replace_body(
        SOURCE,
        "refuse",
        "{self.progress=Progress::Refused;self.original.refuse();self.socket=None;}"
    )));
    assert!(!same_local_original(&replace_body(
        SOURCE,
        "refuse",
        "{self.progress=Progress::Captured;self.original.refuse();}"
    )));
}

#[test]
fn actual_unadmitted_resource_exposes_no_owner_fd_clock_or_positive_disposition() {
    let source = syn::parse_file(SOURCE).unwrap();
    let owner = source
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Struct(s) if s.ident == "UnadmittedScheduledBackupClient" => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(owner.fields.len(), 7);
    assert!(
        owner
            .fields
            .iter()
            .all(|f| matches!(f.vis, syn::Visibility::Inherited))
    );
    let methods = source
        .items
        .iter()
        .filter_map(|i| match i {
            syn::Item::Impl(i) if i.trait_.is_none() => Some(i),
            _ => None,
        })
        .flat_map(|i| i.items.iter())
        .filter_map(|i| match i {
            syn::ImplItem::Fn(f) => Some(f.sig.ident.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        methods,
        [
            "connect_hello",
            "connect_and_send_hello",
            "check_window",
            "check_socket",
            "refuse"
        ]
    );
    let drop = source
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Impl(i)
                if i.trait_
                    .as_ref()
                    .is_some_and(|(_, p, _)| p.is_ident("Drop")) =>
            {
                i.items.iter().find_map(|f| match f {
                    syn::ImplItem::Fn(f) => Some(f),
                    _ => None,
                })
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        drop.block.to_token_stream().to_string(),
        syn::parse_str::<syn::Block>("{ self.refuse(); }")
            .unwrap()
            .to_token_stream()
            .to_string()
    );
    let parent = syn::parse_file(include_str!("../scheduled_backup.rs")).unwrap();
    assert_eq!(parent.items.iter().filter(|i|matches!(i,syn::Item::Mod(m) if m.ident=="client" && m.content.is_none() && m.attrs.is_empty() && matches!(m.vis,syn::Visibility::Inherited))).count(),1);
    let root = syn::parse_file(include_str!("../../../native_enrollment.rs")).unwrap();
    for (name, path) in [
        (
            "scheduled_backup_client_result",
            "native_enrollment/channel/scheduled_backup/client_result.rs",
        ),
        (
            "scheduled_backup_client_source_tests",
            "native_enrollment/channel/scheduled_backup/client_source_tests.rs",
        ),
    ] {
        let modules = root
            .items
            .iter()
            .filter_map(|i| match i {
                syn::Item::Mod(m) if m.ident == name => Some(m),
                _ => None,
            })
            .collect::<Vec<_>>();
        let [module] = modules.as_slice() else {
            panic!("actual compiled client module missing or duplicated");
        };
        assert!(module.content.is_none() && matches!(module.vis, syn::Visibility::Inherited));
        assert_eq!(module.attrs.iter().filter(|a|matches!(&a.meta,syn::Meta::NameValue(meta) if meta.path.is_ident("path") && matches!(&meta.value,syn::Expr::Lit(lit) if matches!(&lit.lit,syn::Lit::Str(value) if value.value()==path)))).count(),1);
    }
}
