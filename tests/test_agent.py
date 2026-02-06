#!/usr/bin/env python3
"""
Simple test script to verify the monitoring agent functionality.
"""

import os
import sys
import tempfile
import json
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))


def test_imports():
    """Test that all modules can be imported."""
    print("Testing module imports...")
    try:
        from src import baseline
        from src import fim
        from src import persistence
        from src import detection_engine
        from src import logger
        import main
        print("  ✓ All modules imported successfully")
        return True
    except ImportError as e:
        print(f"  ✗ Import failed: {e}")
        return False


def test_baseline_manager():
    """Test baseline manager functionality."""
    print("\nTesting baseline manager...")
    from src.baseline import BaselineManager
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        baseline_path = f.name
    
    try:
        manager = BaselineManager(baseline_path)
        
        # Test baseline creation
        test_fim_data = {
            "files": {
                "/test/file1.txt": {
                    "path": "/test/file1.txt",
                    "hash": "abc123",
                    "size": 100
                }
            }
        }
        test_persistence_data = {
            "entries": [
                {"type": "cron", "command": "test"}
            ]
        }
        
        success = manager.create_baseline(test_fim_data, test_persistence_data)
        if not success:
            print("  ✗ Failed to create baseline")
            return False
        
        # Test baseline loading
        loaded = manager.load_baseline()
        if not loaded:
            print("  ✗ Failed to load baseline")
            return False
        
        # Test integrity verification
        if not manager.verify_integrity(loaded):
            print("  ✗ Integrity verification failed")
            return False
        
        print("  ✓ Baseline manager working correctly")
        return True
        
    finally:
        if os.path.exists(baseline_path):
            os.unlink(baseline_path)


def test_fim():
    """Test file integrity monitoring."""
    print("\nTesting file integrity monitoring...")
    from src.fim import FileIntegrityMonitor
    
    # Create test file
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
        f.write("test content")
        test_file = f.name
    
    try:
        fim = FileIntegrityMonitor([test_file])
        
        # Test hash calculation
        file_hash = fim.calculate_file_hash(Path(test_file))
        if not file_hash:
            print("  ✗ Hash calculation failed")
            return False
        
        # Test metadata extraction
        metadata = fim.get_file_metadata(Path(test_file))
        if not metadata:
            print("  ✗ Metadata extraction failed")
            return False
        
        # Test baseline snapshot
        snapshot = fim.create_baseline_snapshot()
        if not snapshot or "files" not in snapshot:
            print("  ✗ Snapshot creation failed")
            return False
        
        print("  ✓ FIM working correctly")
        return True
        
    finally:
        if os.path.exists(test_file):
            os.unlink(test_file)


def test_persistence_monitor():
    """Test persistence monitoring."""
    print("\nTesting persistence monitor...")
    from src.persistence import PersistenceMonitor
    
    monitor = PersistenceMonitor(monitor_user_autostart=False)
    
    # Test snapshot creation (may have permission errors, that's ok)
    snapshot = monitor.create_baseline_snapshot()
    if "entries" not in snapshot or "counts" not in snapshot:
        print("  ✗ Snapshot structure invalid")
        return False
    
    print(f"  Found {snapshot['counts']['total']} persistence entries")
    print("  ✓ Persistence monitor working correctly")
    return True


def test_detection_engine():
    """Test detection engine."""
    print("\nTesting detection engine...")
    from src.detection_engine import DetectionEngine
    
    engine = DetectionEngine()
    
    # Test with suspicious persistence entry
    test_change = {
        "type": "persistence_created",
        "entry": {
            "type": "cron",
            "command": "/tmp/malicious.sh",
            "executable": "/tmp/malicious.sh",
            "user": "root"
        }
    }
    
    alerts = engine.analyze_changes([], [test_change])
    
    if not alerts:
        print("  ✗ No alerts generated for suspicious entry")
        return False
    
    alert = alerts[0]
    if alert["risk_level"] != "HIGH":
        print(f"  ✗ Wrong risk level: {alert['risk_level']}")
        return False
    
    print("  ✓ Detection engine working correctly")
    return True


def test_logger():
    """Test logger functionality."""
    print("\nTesting logger...")
    from src.logger import EventLogger
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False) as f:
        log_path = f.name
    
    try:
        logger = EventLogger(log_path)
        
        # Test logging
        event_id = logger.log_event("test_event", "HIGH", "Test message")
        if not event_id:
            print("  ✗ Event logging failed")
            return False
        
        # Test reading logs
        logs = logger.read_logs()
        if not logs or len(logs) == 0:
            print("  ✗ Log reading failed")
            return False
        
        # Test statistics
        stats = logger.get_statistics()
        if stats["total_events"] != 1:
            print("  ✗ Statistics incorrect")
            return False
        
        print("  ✓ Logger working correctly")
        return True
        
    finally:
        if os.path.exists(log_path):
            os.unlink(log_path)


def main():
    """Run all tests."""
    print("=" * 60)
    print("MONITORING AGENT TEST SUITE")
    print("=" * 60)
    
    tests = [
        test_imports,
        test_baseline_manager,
        test_fim,
        test_persistence_monitor,
        test_detection_engine,
        test_logger
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            if test():
                passed += 1
            else:
                failed += 1
        except Exception as e:
            print(f"  ✗ Test crashed: {e}")
            import traceback
            traceback.print_exc()
            failed += 1
    
    print("\n" + "=" * 60)
    print("TEST RESULTS")
    print("=" * 60)
    print(f"Passed: {passed}/{len(tests)}")
    print(f"Failed: {failed}/{len(tests)}")
    
    if failed == 0:
        print("\n✓ All tests passed!")
        return 0
    else:
        print(f"\n✗ {failed} test(s) failed")
        return 1


if __name__ == '__main__':
    sys.exit(main())
