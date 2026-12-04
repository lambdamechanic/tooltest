#[path = "../test_server.rs"]
mod test_server;

#[cfg(test)]
#[path = "../../tests/internal/test_server_tests.rs"]
mod tests;

fn main() {
    test_server::run_main();
}
