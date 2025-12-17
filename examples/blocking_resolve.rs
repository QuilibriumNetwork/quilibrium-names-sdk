use quilibrium_names_sdk::blocking::QnsClient;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a client
    let client = QnsClient::default();

    // Resolve a single name
    match client.resolve("example.q") {
        Ok(record) => {
            println!("Name: {}", record.full_name());
            println!("Authority Key: {}", record.header.authority_key);
            println!("Address: {}", record.address);
        }
        Err(e) => {
            eprintln!("Error resolving name: {}", e);
        }
    }

    // Batch resolve multiple names
    let names = vec![
        "alice.q".to_string(),
        "bob.q".to_string(),
        "charlie.q".to_string(),
    ];

    match client.resolve_batch(names) {
        Ok(records) => {
            for (idx, record) in records.iter().enumerate() {
                match record {
                    Some(r) => println!("Record {}: {}", idx, r.full_name()),
                    None => println!("Record {}: Not found", idx),
                }
            }
        }
        Err(e) => {
            eprintln!("Error batch resolving: {}", e);
        }
    }

    // Get subdomains
    match client.get_subdomains("example.q") {
        Ok(subdomains) => {
            println!("Subdomains of example.q:");
            for subdomain in subdomains {
                println!("  - {}", subdomain.full_name());
            }
        }
        Err(e) => {
            eprintln!("Error getting subdomains: {}", e);
        }
    }

    Ok(())
}
