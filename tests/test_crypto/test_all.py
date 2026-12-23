"""
Comprehensive test runner for all SCAR cryptographic implementations.
"""
import unittest
import sys
import os

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import all test modules
from test_aes_cipher import TestAESCipher
from test_sm4_cipher import TestSM4Cipher
from test_rsa_signature import TestRSASignature
from test_ecc_signature import TestECCSignature
from test_sm2_signature import TestSM2Signature
from test_dilithium_signature import TestDilithiumSignature


def create_test_suite():
    """Create a comprehensive test suite."""
    suite = unittest.TestSuite()
    loader = unittest.TestLoader()
    
    # Add symmetric cipher tests
    suite.addTests(loader.loadTestsFromTestCase(TestAESCipher))
    suite.addTests(loader.loadTestsFromTestCase(TestSM4Cipher))
    
    # Add signature algorithm tests
    suite.addTests(loader.loadTestsFromTestCase(TestRSASignature))
    suite.addTests(loader.loadTestsFromTestCase(TestECCSignature))
    suite.addTests(loader.loadTestsFromTestCase(TestSM2Signature))
    suite.addTests(loader.loadTestsFromTestCase(TestDilithiumSignature))
    
    return suite


def run_all_tests():
    """Run all tests and generate a report."""
    print("=" * 60)
    print("SCAR Cryptographic Library Test Suite")
    print("=" * 60)
    
    # Create test suite
    suite = create_test_suite()
    
    # Run tests with detailed output
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 60)
    print("TEST SUMMARY")
    print("=" * 60)
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print(f"Success rate: {((result.testsRun - len(result.failures) - len(result.errors)) / result.testsRun * 100):.1f}%")
    
    if result.failures:
        print("\nFAILURES:")
        for test, traceback in result.failures:
            print(f"- {test}: {traceback.split('AssertionError: ')[-1].split('\\n')[0]}")
    
    if result.errors:
        print("\nERRORS:")
        for test, traceback in result.errors:
            print(f"- {test}: {traceback.split('\\n')[-2]}")
    
    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_all_tests()
    sys.exit(0 if success else 1)
