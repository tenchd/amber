#[cfg(test)]
mod tests {
    use std::{fs, io::Write};
    use std::fs::File;
    use std::path::PathBuf;
use crate::verify;
use crate::{MerkleTree, build_merkle_tree_from_directory, merkle::{MerkleProof, TimestampedMerkleTree, double_hash, double_hash_from_file, parse_hash_from_str}
    };
    use hex_literal::hex;
    use hex_fmt::HexFmt;
    use config::Config;
    extern crate rand;
    use rand::{RngExt};
    use base64::prelude::*;


    #[test]
    fn basic_test() {
        let data: Vec<&[u8]> = vec![
            b"Hello, world!",
            b"Long messageeeeeeee!",
            b"short",
            b"Another message",
            b"Data 5",
            b"Data 6",
            b"Data 7",
        ];
        let merkle_tree = MerkleTree::new_from_data(data.clone());
        println!("Merkle tree has root hash: {}... and contains {} leaves", HexFmt(&merkle_tree.get_root_hash()[..4]), merkle_tree.num_leaves);
        merkle_tree.verify_tree();

        for i in 0..merkle_tree.nodes.len() {
            let node = &merkle_tree.nodes[i];
            assert!(node.index == i, "Node index mismatch at node {}: expected {}, got {}", i, i, node.index);
        }

        for (i, d) in data.iter().enumerate() {
            let actual_index = i + 1;
            let is_valid = merkle_tree.verify(d);
            assert!(is_valid, "Data: {:?} at index {} should be valid", String::from_utf8_lossy(d), actual_index);
        }

        let invalid_data: Vec<&[u8]> = vec![
            b"invalid data",
            b"Another invalid message",
            b"shorter",
            b"Data 5.",
        ];
        for (_, d) in invalid_data.iter().enumerate() {
            assert!(!merkle_tree.verify(d), "Data: {:?} should be invalid", String::from_utf8_lossy(d));
        }
    }

    #[test]
    fn test_verify_proof() {
        let data: Vec<&[u8]> = vec![
            b"Hello, world!",
            b"Long messageeeeeeee!",
            b"short",
            b"Another message",
            b"Data 5",
            b"Data 6",
            b"Data 7",
        ];
        let merkle_tree = MerkleTree::new_from_data(data.clone());
        merkle_tree.verify_tree();
        let dummy_identifier = "TESTMRKL";
        let dummy_tx_hash_string = "b82b914e29fb08e65e49156231b68c38c3bcb246f6a7d8ec22477478a9f1b832";
        let dummy_tx_hash = parse_hash_from_str(dummy_tx_hash_string).unwrap();
        let dummy_explain_hash = [0_u8; 32];
        let timestamped_tree = TimestampedMerkleTree::new_without_time(merkle_tree, dummy_identifier, dummy_tx_hash, dummy_explain_hash);
        let autoaccept = true;

        for (i, d) in data.iter().enumerate() {
            println!("testing proof for leaf index {} (data: {:?})", i + 1, String::from_utf8_lossy(d));
            let proof = timestamped_tree.produce_proof(i + 1);
            let result = proof.verify_proof_for_data(d, autoaccept, true);
            assert!(result.is_ok(), "Proof should be valid for data: {:?}", String::from_utf8_lossy(d));
        }
    }

    #[test]
    fn stress_test() {
        for num_leaves in [1000, 5983, 10985,
         109484,
         ] {
            println!("Testing with {} leaves", num_leaves);
            let data: Vec<Vec<u8>> = (0..num_leaves).map(|i| format!("Data {}", i).into_bytes()).collect();
            let data_refs: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();
            let merkle_tree = MerkleTree::new_from_data(data_refs.clone());
            println!("Merkle tree has root hash: {:x?}... and contains {} leaves", HexFmt(&merkle_tree.get_root_hash()[..4]), merkle_tree.num_leaves);
            merkle_tree.verify_tree();

            assert!(merkle_tree.verify(b"Data 500"), "Data 500 should be valid without index");
            assert!(!merkle_tree.verify(b"Invalid data"), "Invalid data should not be valid without index");

            for i in 0..num_leaves {
                let data_str = format!("Data {}", i);
                assert!(merkle_tree.verify(data_str.as_bytes()), "Data {} should be valid", i);
            }

            let dummy_identifier = "TESTMRKL";
            let dummy_tx_hash = [0_u8; 32];
            let dummy_explain_hash = [0_u8; 32];
            let timestamped_tree = TimestampedMerkleTree::new_without_time(merkle_tree, dummy_identifier, dummy_tx_hash, dummy_explain_hash);
            let autoaccept = true;

            for (i, d) in data_refs.iter().enumerate() {
                //println!("testing proof for leaf index {} (data: {:?})", i + 1, String::from_utf8_lossy(d));
                let proof = timestamped_tree.produce_proof(i + 1);
                let result = proof.verify_proof_for_data(d, autoaccept, true);
                assert!(result.is_ok(), "Proof should be valid for data: {:?}", String::from_utf8_lossy(d));
            }
        }
    }

    #[test]
    fn build_tree_from_files() {
        let path = &PathBuf::from("testing/small_corpus");
        let merkle_tree = build_merkle_tree_from_directory(path).unwrap();
        println!("Merkle tree built from directory {} has root hash: {}... and contains {} leaves", path.to_string_lossy(), HexFmt(&merkle_tree.get_root_hash()[..4]), merkle_tree.num_leaves);
        merkle_tree.verify_tree();
        assert!(merkle_tree.verify_from_file(&PathBuf::from("testing/small_corpus/pg1.txt")).unwrap(), "tree should say yes to pg1.txt");
        assert!(merkle_tree.verify_from_file(&PathBuf::from("testing/small_corpus/amber.jpg")).unwrap(), "tree should say yes to amber.jpg");
        assert!(merkle_tree.verify_from_file(&PathBuf::from("testing/small_corpus/another_subdirectory/example_doc.docx")).unwrap(), "tree should say yes to amber.jpg");

        let dummy_identifier = "TESTMRKL";
        let dummy_tx_hash = [0_u8; 32];
        let dummy_explain_hash = [0_u8; 32];
        let timestamped_tree = TimestampedMerkleTree::new_without_time(merkle_tree, dummy_identifier, dummy_tx_hash, dummy_explain_hash);
        let autoaccept = true;

        let proof = timestamped_tree.produce_proof(4);
        //below is brittle; relies on a specific ordering of the files in the merkle tree which my code doesn't explicitly enforce. fix this later when i rethink indices
        let result = proof.verify_proof_for_file(&PathBuf::from("testing/small_corpus/pg6.txt"), autoaccept, true);
        assert!(result.is_ok(), "proof should be valid for pg6.txt");
        println!("Proof for pg6.txt: {}", proof);
    }

    #[test]
    fn double_hash_match() {
        // got the following value from applying sha25sum twice to a file with contents "This is a short test file.".
        let expected_hash = hex!("788480f6d1312efdc351d804105641a8245a121a1bdcab8a7007abbc8b6ea115");

        let path = &PathBuf::from("testing/small_corpus/textfile.txt");
        let hash = crate::merkle::double_hash_from_file(path).unwrap();
        println!("Double hash for {}: {}", path.to_string_lossy(), HexFmt(&hash));
        assert!(hash == expected_hash, "Hash does not match expected value");
        println!("Double hash for {}: {}", path.to_string_lossy(), HexFmt(&hash[..4]));

        let data = b"This is an example text file.";
        let hash = crate::merkle::double_hash(data);
        assert!(hash == expected_hash, "Hash does not match expected value");
        println!("Double hash for data: {}", HexFmt(&hash[..4]));
    }

    #[test]
    fn tree_fossilization_stability() {
        let path = &PathBuf::from("testing/small_corpus");
        let merkle_tree = build_merkle_tree_from_directory(path).unwrap();
        let test_filename = &PathBuf::from("testing/custom_pg_test.txt");
        let date = "Christmas";
        merkle_tree.write_unfinished_tree_to_file(test_filename, date).unwrap();
        let (unfossilized_tree, _) = MerkleTree::new_from_unfinished_tree_file(test_filename).unwrap();
        assert!(merkle_tree.get_root_hash() == unfossilized_tree.get_root_hash());
        fs::remove_file(test_filename).unwrap();

        let dummy_identifier = "FAKEMRKL";
        let dummy_tx_hash = [0_u8; 32];
        let dummy_explain_hash = [0_u8; 32];
        let corpus_name = "test_corpus";

        let timestamped_tree = TimestampedMerkleTree::new_without_time(merkle_tree, dummy_identifier, dummy_tx_hash, dummy_explain_hash);
        timestamped_tree.fossilize_tree(test_filename, corpus_name).unwrap();
        let (unfossilized_timestamped_tree, _) = TimestampedMerkleTree::new_from_fossilized_tree(test_filename).unwrap();
        assert!(unfossilized_timestamped_tree.tree.get_root_hash() == timestamped_tree.tree.get_root_hash());
        assert!(unfossilized_timestamped_tree.block_height == timestamped_tree.block_height);
        assert!(unfossilized_timestamped_tree.identifier == timestamped_tree.identifier);
        assert!(unfossilized_timestamped_tree.tx_hash == timestamped_tree.tx_hash);
        assert!(unfossilized_timestamped_tree.explain_hash == timestamped_tree.explain_hash);
        fs::remove_file(test_filename).unwrap();
    }

    #[test]
    fn proof_fossilization_stability() {
        let path = &PathBuf::from("testing/small_corpus");
        let merkle_tree = build_merkle_tree_from_directory(path).unwrap();
        let temp_proof_filename = &PathBuf::from("testing/temp_proof.txt");

        let dummy_identifier = "TESTMRKL";
        let dummy_tx_hash = [0_u8; 32];
        let dummy_explain_hash = [0_u8; 32];
        let dummy_corpus_name = "test_corpus";
        let timestamped_tree = TimestampedMerkleTree::new_without_time(merkle_tree, dummy_identifier, dummy_tx_hash, dummy_explain_hash);

        for i in 0..timestamped_tree.tree.num_leaves {
            let proof = timestamped_tree.produce_proof(i+1);
            proof.fossilize_proof(temp_proof_filename, dummy_corpus_name).unwrap();
            let unfossilized = MerkleProof::new_from_file(temp_proof_filename).unwrap();
            assert_eq!(proof.root_hash, unfossilized.root_hash);
            let proof_length = proof.proof_hashes.len();
            assert_eq!(proof_length, unfossilized.proof_hashes.len());
            for i in 0..proof_length {
                assert_eq!(proof.proof_hashes[i], unfossilized.proof_hashes[i]);
                assert_eq!(proof.proof_directions[i], unfossilized.proof_directions[i]);
            }
        }
        fs::remove_file(temp_proof_filename).unwrap();
    }

    #[test]
    fn basic_tag() {
        let path = &PathBuf::from("testing/small_corpus");
        let merkle_tree = build_merkle_tree_from_directory(path).unwrap();
        let identifier = "XMPLMRKL";
        let merkle_root_hash = merkle_tree.get_root_hash();
        println!("{}", HexFmt(merkle_root_hash));
        let num_leaves: u32 = merkle_tree.num_leaves.try_into().expect("Too many leaves to write as u32");
        let explainer_file_path = &PathBuf::from("testing/dummy_explain.txt");
        let explainer_hash = double_hash_from_file(explainer_file_path).unwrap();
        let tag = crate::tag::create_chain_tag(identifier, num_leaves, merkle_root_hash, explainer_hash);
        let expected_tag = hex!("58 4d 50 4c 4d 52 4b 4c 00 00 00 0e 64 36 c0 aa 73 e4 93 fc f2 fb ba 2b 76 5f bd 98 a4 05 9f 58 21 e1 74 0f 64 86 6d 7a 1c 0a 42 16 a0 e5 8f 0d df 84 5d c1 ce 07 79 33 7c 91 89 c3 0b 91 6e 7d 62 94 96 ac 85 18 ac 6b c7 50 9e 61");
        println!("{}", HexFmt(&tag));
        assert_eq!(tag, expected_tag);
    }

    #[test]
    fn verify_altered_file(){
        let path = &PathBuf::from("testing/small_corpus");
        let merkle_tree = build_merkle_tree_from_directory(path).unwrap();
        let genuine_text = &PathBuf::from("testing/small_corpus/textfile.txt");
        assert!(merkle_tree.verify_from_file(genuine_text).unwrap());
        // now try with an altered version I made.
        let altered_text = &PathBuf::from("testing/altered_textfile.txt");
        assert!(!merkle_tree.verify_from_file(altered_text).unwrap());
    }

    //ignoring this test for now because it requires access to the entire PG corpus.
    #[test]
    #[ignore]
    fn authenticate_entire_corpus(){
        let test_filename = &PathBuf::from("testing/reference_timestamp/pgmerkle.txt");
        let (timestamped_tree, _) = TimestampedMerkleTree::new_from_fossilized_tree(test_filename).unwrap();
        let settings = Config::builder()
                    .add_source(config::File::with_name("config"))
                    .build()
                    .unwrap();
        let path = &PathBuf::from(settings.get_string("corpus_path").unwrap());
        let filepaths = crate::get_filenames_from_directory(&path, false);
        for filepath in filepaths{
            assert!(timestamped_tree.tree.verify_from_file(&filepath).unwrap(), "file at path {} did not authenticate", filepath.to_string_lossy());
        }
    }

    #[test]
    fn blockchain_tree_verification() {
        let tree_filename = &PathBuf::from("testing/reference_timestamp/pgmerkle.txt");
        let explain_filename = &PathBuf::from("testing/reference_timestamp/canonical_pg_explain.txt");
        let incorrect_explain_filename = &PathBuf::from("testing/incorrect_explain.txt");
        let (mut timestamped_tree, _) = TimestampedMerkleTree::new_from_fossilized_tree(tree_filename).unwrap();
        let autoaccept = false;
        println!("create correct tag and verify that it exists on the blockchain at the correct block height and tx hash.");
        let result = timestamped_tree.verify_timestamp(explain_filename, autoaccept);
        assert!(result.is_ok());
        println!("------------");
        println!("use incorrect explain file. verification should fail immediately.");
        let badresult = timestamped_tree.verify_timestamp(incorrect_explain_filename, autoaccept);
        match badresult {
            Ok(_) => panic!("Verifying timestamp with incorrect explain.txt should have failed."),
            Err(reason) => {
                assert_eq!(reason, crate::FailureReason::ExplainHashMismatch);
                println!("The reason this one failed is: {}", reason);
            },
        }
        println!("------------");
        println!("now force a check with an incorrect tag. blockchain verification should fail.");
        let bad_identifier = "WRONGLBL";
        let badresult = crate::verify::verify_tree_timestamp(bad_identifier, &timestamped_tree.tree, timestamped_tree.explain_hash, timestamped_tree.tx_hash);
        match badresult {
            Ok(_) => panic!("Verify timestamp with incorrect identifier in tag should have failed."),
            Err(reason) => {
                assert_eq!(reason, crate::FailureReason::TagNotFound);
                println!("The reason this one failed is: {}", reason);
            },
        }
    }

    #[test]
    fn blockchain_proof_verification() {
        println!("create a few proof files, and verify them on the chain as well.");
        let tree_filename = &PathBuf::from("testing/reference_timestamp/pgmerkle.txt");
        let dummy_corpus_name = "Project Gutenberg";
        let (timestamped_tree, _) = TimestampedMerkleTree::new_from_fossilized_tree(tree_filename).unwrap();
        let autoaccept = false;
        
        for _i in 1..4 {
            let index = rand::rng().random_range(0..timestamped_tree.tree.num_leaves);
            println!("Testing proof for leaf with index {}", index);
            let starting_hash = timestamped_tree.tree.nodes[index].hash;
            let proof = timestamped_tree.produce_proof(index);
            let result = proof.verify_proof(starting_hash, true);
            assert!(result.is_ok());
            let chain_result = verify::verify_proof_timestamp(&proof, true);
            assert!(chain_result.is_ok());
        }

        println!("Testing proof generated from corpus file");
        let text_to_verify = &PathBuf::from("testing/pg996.txt");
        let proof = timestamped_tree.produce_proof_from_file(text_to_verify).unwrap();
        let result = proof.verify_proof_for_file(text_to_verify, autoaccept, true);
        proof.fossilize_proof(&PathBuf::from("testing/pg996_proof.txt"), dummy_corpus_name).unwrap();
        assert!(result.is_ok());
    }

    #[test]
    fn build_tree_from_hashes_file() {
        let hashes_filename = &PathBuf::from("testing/hashes.txt");
        let (tree_from_hashes, _) = MerkleTree::new_from_hashes(hashes_filename).unwrap();
        let tree_from_files = build_merkle_tree_from_directory(&PathBuf::from("testing/small_corpus")).unwrap();
        assert!(tree_from_files.get_root_hash() == tree_from_hashes.get_root_hash());
        assert!(tree_from_files.num_leaves == tree_from_hashes.num_leaves);
    }

    #[test]
    #[ignore]
    fn time_hash_build() {
        let lengths: Vec<usize> = vec![10,100,1000, 10000, 100000, 1000000];
        for length in lengths {
            let filename = &PathBuf::from(format!("testing/hashes/{}_hashes.txt", length));

            let mut file = File::create(&filename).expect("failed to create file");
            file.write_all(format!("{}\n", length).as_bytes()).unwrap();
            for i in 0..length {
                let i_hash = double_hash(&i.to_be_bytes());
                let line = format!("{}\n", BASE64_STANDARD.encode(i_hash));
                file.write_all(line.as_bytes()).expect("Could not write line");
            }

            let now = std::time::Instant::now();
            let _tree = MerkleTree::new_from_hashes(&filename);
            let elapsed_time = now.elapsed();
            println!("Building tree with {} leaves took {} ms.", length, elapsed_time.as_millis());
        }
    }

    // ensures that building a merkle tree from a corpus and building it from the leaf hashes derived from that corpus give the same tree.
    #[test]
    fn leaf_hash_build_equivalence() {
        let test_timestamp_dir = "testing/test_timestamp/";
        std::fs::create_dir(test_timestamp_dir).unwrap();

        let corpus_path = &PathBuf::from("testing/small_corpus");
        let hashes_path = &PathBuf::from("testing/test_timestamp/leaf_hashes.txt");
        let hash_source = false;
        let generated_tree_filename = &PathBuf::from("testing/test_timestamp/tree.txt");
        let generated_explain_filename = &PathBuf::from("testing/test_timestamp/explain.txt");
        let generated_tag_filename = &PathBuf::from("testing/test_timestamp/tag.txt");
        let corpus_name = "test_corpus";
        let locktime = 0;
        let identifier = "XMPLMRKL";

        crate::build_timestamp(&corpus_path, &hashes_path, hash_source, &generated_tree_filename, generated_explain_filename, generated_tag_filename, &corpus_name, locktime, &identifier, None, None, None).unwrap();

        println!("hi");

        let unfinished_tree_filename = &PathBuf::from(format!("{}_unfinished.txt",generated_tree_filename.to_string_lossy()));
        let (corpus_tree, _) = MerkleTree::new_from_unfinished_tree_file(&unfinished_tree_filename).unwrap();

        println!("bye");
        
        let hash_source = true;

        crate::build_timestamp(&corpus_path, &hashes_path, hash_source, &generated_tree_filename, generated_explain_filename, generated_tag_filename, &corpus_name, locktime, &identifier,None, None, None).unwrap();

        let (leaf_hashes_tree, _) = MerkleTree::new_from_unfinished_tree_file(&unfinished_tree_filename).unwrap();

        std::fs::remove_file(hashes_path).unwrap();
        std::fs::remove_file(unfinished_tree_filename).unwrap();
        std::fs::remove_file(generated_explain_filename).unwrap();
        std::fs::remove_file(generated_tag_filename).unwrap();
        std::fs::remove_dir(test_timestamp_dir).unwrap();

        assert!(corpus_tree.get_root_hash() == leaf_hashes_tree.get_root_hash());
    }

    #[test]
    fn script() {
        let receiving_address = "bc1qfy2am9425zupl52a2fjsh2cjp09ar3g3ct6mgp";
        let balance = 0.255;
        let tag = "50474d45524b4c4500012d39e56bf7ee52b351da728a072dd6146450616de1e310d9243cf8428d777081dde1deb4859fb5f483d0251cbe9ebe9908e0591a53511311ee07b134354eac324e22";
        println!("{}", crate::generate_op_return_script(receiving_address, balance, tag).unwrap().0);
    }

    #[test]
    fn confirmations() {
        let tx_hash_string = "d5f5811800e195cbd865f504bb8e9bd2277eba4c15b72856fab6de7da06f4662";
        println!("number of confirmations: {}", verify::check_confirmations(tx_hash_string).unwrap());
    }
}