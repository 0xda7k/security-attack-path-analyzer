"""
Cache Manager
Caches parsed log events to avoid re-parsing unchanged files
"""

import pickle
import hashlib
import logging
from pathlib import Path
from typing import List, Optional, Any
from datetime import datetime, timedelta

from config_manager import config

logger = logging.getLogger(__name__)


class CacheManager:
    """Manages caching of parsed events"""
    
    def __init__(self, cache_dir: str = ".cache"):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(exist_ok=True)
        self.enabled = config.get('performance.enable_caching', True)
        self.cache_ttl_hours = config.get('performance.cache_ttl_hours', 24)
    
    def _get_file_hash(self, file_path: Path) -> str:
        """
        Calculate hash of file contents for cache validation
        """
        hasher = hashlib.md5()
        
        try:
            with open(file_path, 'rb') as f:
                # Read in chunks to handle large files
                for chunk in iter(lambda: f.read(8192), b''):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception as e:
            logger.error(f"Error calculating file hash: {e}")
            return ""
    
    def _get_cache_path(self, file_path: Path) -> Path:
        """Get cache file path for a log file"""
        # Use filename + hash as cache key
        cache_name = f"{file_path.name}.cache"
        return self.cache_dir / cache_name
    
    def _get_metadata_path(self, cache_path: Path) -> Path:
        """Get metadata file path for a cache file"""
        return cache_path.with_suffix('.meta')
    
    def _is_cache_valid(self, metadata_path: Path, file_hash: str) -> bool:
        """Check if cached data is still valid"""
        try:
            if not metadata_path.exists():
                return False
            
            with open(metadata_path, 'r') as f:
                metadata = eval(f.read())  # Simple metadata format
            
            # Check hash match
            if metadata.get('file_hash') != file_hash:
                logger.debug("Cache invalid: file hash mismatch")
                return False
            
            # Check age
            cached_time = datetime.fromisoformat(metadata.get('cached_at'))
            age = datetime.now() - cached_time
            if age > timedelta(hours=self.cache_ttl_hours):
                logger.debug(f"Cache expired: {age.total_seconds() / 3600:.1f} hours old")
                return False
            
            return True
        except Exception as e:
            logger.warning(f"Error validating cache: {e}")
            return False
    
    def get_cached_events(self, file_path: Path) -> Optional[List[Any]]:
        """
        Retrieve cached events for a file
        
        Returns:
            List of events if cache is valid, None otherwise
        """
        if not self.enabled:
            return None
        
        if not file_path.exists():
            return None
        
        cache_path = self._get_cache_path(file_path)
        metadata_path = self._get_metadata_path(cache_path)
        
        # Check if cache exists and is valid
        if not cache_path.exists():
            logger.debug(f"No cache found for {file_path.name}")
            return None
        
        file_hash = self._get_file_hash(file_path)
        if not self._is_cache_valid(metadata_path, file_hash):
            logger.debug(f"Cache invalid for {file_path.name}")
            return None
        
        # Load cached events
        try:
            with open(cache_path, 'rb') as f:
                events = pickle.load(f)
            logger.info(f"✓ Loaded {len(events)} events from cache for {file_path.name}")
            return events
        except Exception as e:
            logger.error(f"Error loading cache: {e}")
            return None
    
    def cache_events(self, file_path: Path, events: List[Any]) -> bool:
        """
        Cache parsed events for a file
        
        Returns:
            True if caching succeeded, False otherwise
        """
        if not self.enabled:
            return False
        
        if not file_path.exists():
            return False
        
        cache_path = self._get_cache_path(file_path)
        metadata_path = self._get_metadata_path(cache_path)
        
        try:
            # Save events
            with open(cache_path, 'wb') as f:
                pickle.dump(events, f)
            
            # Save metadata
            file_hash = self._get_file_hash(file_path)
            metadata = {
                'file_hash': file_hash,
                'cached_at': datetime.now().isoformat(),
                'event_count': len(events),
                'file_size': file_path.stat().st_size
            }
            
            with open(metadata_path, 'w') as f:
                f.write(str(metadata))
            
            logger.info(f"✓ Cached {len(events)} events for {file_path.name}")
            return True
        except Exception as e:
            logger.error(f"Error caching events: {e}")
            return False
    
    def clear_cache(self, file_path: Optional[Path] = None):
        """
        Clear cache for a specific file or all cached files
        """
        try:
            if file_path:
                # Clear cache for specific file
                cache_path = self._get_cache_path(file_path)
                metadata_path = self._get_metadata_path(cache_path)
                
                if cache_path.exists():
                    cache_path.unlink()
                if metadata_path.exists():
                    metadata_path.unlink()
                
                logger.info(f"Cleared cache for {file_path.name}")
            else:
                # Clear all cache files
                for cache_file in self.cache_dir.glob('*.cache'):
                    cache_file.unlink()
                for meta_file in self.cache_dir.glob('*.meta'):
                    meta_file.unlink()
                
                logger.info("Cleared all cache files")
        except Exception as e:
            logger.error(f"Error clearing cache: {e}")
    
    def get_cache_stats(self) -> dict:
        """Get statistics about cached files"""
        try:
            cache_files = list(self.cache_dir.glob('*.cache'))
            total_size = sum(f.stat().st_size for f in cache_files)
            
            return {
                'cached_files': len(cache_files),
                'total_size_mb': total_size / (1024 * 1024),
                'cache_enabled': self.enabled
            }
        except Exception as e:
            logger.error(f"Error getting cache stats: {e}")
            return {}


# Global cache manager instance
cache_manager = CacheManager()
