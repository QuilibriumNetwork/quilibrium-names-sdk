use quilibrium_names_sdk::non_blocking::QnsClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a client
    let client = QnsClient::default();

    // Resolve a single name
    match client.resolve("example.q").await {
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

    match client.resolve_batch(names).await {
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

    // Reverse lookup
    let address = "QmExampleAddress123";
    match client.reverse_lookup(address).await {
        Ok(names) => {
            println!("Names owned by {}: {:?}", address, names);
        }
        Err(e) => {
            eprintln!("Error in reverse lookup: {}", e);
        }
    }

    // Check availability
    match client.is_available("newname.q").await {
        Ok(available) => {
            if available {
                println!("The name 'newname.q' is available!");
            } else {
                println!("The name 'newname.q' is taken.");
            }
        }
        Err(e) => {
            eprintln!("Error checking availability: {}", e);
        }
    }

    Ok(())
}
