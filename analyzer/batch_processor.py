"""
Batch Processor
Handles large log files by processing in batches to avoid memory issues
"""

from typing import List, Iterator, Callable
from pathlib import Path
import json
import csv

from log_parser import NormalizedEvent, UniversalLogParser
from config_manager import config


class BatchProcessor:
    """Process logs in batches to handle large files"""
    
    def __init__(self, batch_size: int = None):
        self.batch_size = batch_size or config.get('performance.batch_size', 10000)
        self.parser = UniversalLogParser()
    
    def process_file_in_batches(self, file_path: Path, 
                                callback: Callable[[List[NormalizedEvent]], None]) -> int:
        """
        Process a log file in batches
        
        Args:
            file_path: Path to log file
            callback: Function to call with each batch of events
        
        Returns:
            Total number of events processed
        """
        total_events = 0
        
        if file_path.suffix == '.json':
            total_events = self._process_json_batches(file_path, callback)
        elif file_path.suffix == '.csv':
            total_events = self._process_csv_batches(file_path, callback)
        elif file_path.suffix == '.log':
            total_events = self._process_log_batches(file_path, callback)
        else:
            raise ValueError(f"Unsupported file type: {file_path.suffix}")
        
        return total_events
    
    def _process_json_batches(self, file_path: Path, 
                             callback: Callable[[List[NormalizedEvent]], None]) -> int:
        """Process JSON file in batches"""
        total = 0
        batch = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
                if not isinstance(data, list):
                    data = [data]
                
                for item in data:
                    event = self.parser.parse_json_event(item, file_path.stem)
                    if event:
                        batch.append(event)
                        
                        if len(batch) >= self.batch_size:
                            callback(batch)
                            total += len(batch)
                            batch = []
                
                # Process remaining events
                if batch:
                    callback(batch)
                    total += len(batch)
        
        except Exception as e:
            print(f"Error processing {file_path}: {e}")
        
        return total
    
    def _process_csv_batches(self, file_path: Path,
                            callback: Callable[[List[NormalizedEvent]], None]) -> int:
        """Process CSV file in batches"""
        total = 0
        batch = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                
                for row in reader:
                    event = self.parser.parse_csv_event(row, file_path.stem)
                    if event:
                        batch.append(event)
                        
                        if len(batch) >= self.batch_size:
                            callback(batch)
                            total += len(batch)
                            batch = []
                
                # Process remaining events
                if batch:
                    callback(batch)
                    total += len(batch)
        
        except Exception as e:
            print(f"Error processing {file_path}: {e}")
        
        return total
    
    def _process_log_batches(self, file_path: Path,
                            callback: Callable[[List[NormalizedEvent]], None]) -> int:
        """Process log file in batches"""
        total = 0
        batch = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    event = self.parser.parse(line, file_path.stem)
                    if event:
                        batch.append(event)
                        
                        if len(batch) >= self.batch_size:
                            callback(batch)
                            total += len(batch)
                            batch = []
                
                # Process remaining events
                if batch:
                    callback(batch)
                    total += len(batch)
        
        except Exception as e:
            print(f"Error processing {file_path}: {e}")
        
        return total


def stream_events_from_file(file_path: Path) -> Iterator[NormalizedEvent]:
    """
    Generator that yields events one at a time without loading entire file
    Useful for very large files
    """
    parser = UniversalLogParser()
    
    if file_path.suffix == '.json':
        with open(file_path, 'r') as f:
            data = json.load(f)
            if not isinstance(data, list):
                data = [data]
            for item in data:
                event = parser.parse_json_event(item, file_path.stem)
                if event:
                    yield event
    
    elif file_path.suffix == '.csv':
        with open(file_path, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                event = parser.parse_csv_event(row, file_path.stem)
                if event:
                    yield event
    
    elif file_path.suffix == '.log':
        with open(file_path, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    event = parser.parse(line, file_path.stem)
                    if event:
                        yield event
