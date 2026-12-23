#!/usr/bin/env python3
"""
Test runner for SCAR cryptographic library.
"""
import sys
import os
import unittest

# Add the parent directory to Python path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def run_individual_tests():
    """Run individual test modules."""
    test_modules = [
        'test_aes_cipher',
        'test_sm4_cipher', 
        'test_rsa_signature',
        'test_ecc_signature',
        'test_sm2_signature',
        'test_dilithium_signature',
        'test_native_implementations'
    ]
    
    results = {}
    
    for module_name in test_modules:
        print(f"\n{'='*50}")
        print(f"Running {module_name}")
        print('='*50)
        
        try:
            # Import the test module
            module = __import__(module_name)
            
            # Create test suite
            loader = unittest.TestLoader()
            suite = loader.loadTestsFromModule(module)
            
            # Run tests
            runner = unittest.TextTestRunner(verbosity=2)
            result = runner.run(suite)
            
            results[module_name] = {
                'tests_run': result.testsRun,
                'failures': len(result.failures),
                'errors': len(result.errors),
                'success': result.wasSuccessful()
            }
            
        except Exception as e:
            print(f"Error running {module_name}: {e}")
            results[module_name] = {
                'tests_run': 0,
                'failures': 0,
                'errors': 1,
                'success': False,
                'error': str(e)
            }
    
    # Print summary
    print(f"\n{'='*60}")
    print("OVERALL TEST SUMMARY")
    print('='*60)
    
    total_tests = 0
    total_failures = 0
    total_errors = 0
    
    for module_name, result in results.items():
        status = "✓ PASS" if result['success'] else "✗ FAIL"
        total_tests += result['tests_run']
        total_failures += result['failures']
        total_errors += result['errors']
        
        if 'error' in result:
            print(f"{module_name:25} {status:8} - Import Error: {result['error']}")
        else:
            print(f"{module_name:25} {status:8} - {result['tests_run']} tests, {result['failures']} failures, {result['errors']} errors")
    
    print('-'*60)
    print(f"{'TOTAL':25} {'':8} - {total_tests} tests, {total_failures} failures, {total_errors} errors")
    
    success_rate = ((total_tests - total_failures - total_errors) / max(total_tests, 1)) * 100
    print(f"Success rate: {success_rate:.1f}%")
    
    return total_failures == 0 and total_errors == 0

if __name__ == '__main__':
    success = run_individual_tests()
    sys.exit(0 if success else 1)
